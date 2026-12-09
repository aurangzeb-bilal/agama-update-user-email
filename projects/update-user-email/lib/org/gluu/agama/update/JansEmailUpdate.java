package org.gluu.agama.update;

import io.jans.as.common.model.common.User;
import io.jans.as.common.service.common.EncryptionService;
import io.jans.as.common.service.common.UserService;
import io.jans.orm.exception.operation.EntryNotFoundException;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.util.StringHelper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
// import org.gluu.agama.smtp.jans.service.JansEmailService;

import org.gluu.agama.user.EmailUpdate;
import io.jans.agama.engine.script.LogUtils;
import java.io.IOException;
import io.jans.as.common.service.common.ConfigurationService;
import java.security.SecureRandom;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.regex.Pattern;
// Import for MailService and Smtp config
import io.jans.model.SmtpConfiguration;
import io.jans.service.MailService;

import org.gluu.agama.smtp.*;


import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jans.as.server.service.token.TokenService;
import io.jans.as.server.model.common.AuthorizationGrant;
import io.jans.as.server.model.common.AuthorizationGrantList;
import io.jans.as.server.model.common.AbstractToken;
import io.jans.as.server.service.AuthenticationService;
import io.jans.service.CacheService;
import java.security.MessageDigest;

public class JansEmailUpdate extends EmailUpdate {
    private static final Logger logger = LoggerFactory.getLogger(JansEmailUpdate.class);

    private static final String MAIL = "mail";
    private static final String UID = "uid";
    private static final String DISPLAY_NAME = "displayName";
    private static final String GIVEN_NAME = "givenName";
    private static final String LAST_NAME = "sn";
    private static final String PASSWORD = "userPassword";
    private static final String INUM_ATTR = "inum";
    private static final String EXT_ATTR = "jansExtUid";
    private static final String USER_STATUS = "jansStatus";
    private static final String EXT_UID_PREFIX = "github:";
    private static final String LANG = "lang";
    private static final SecureRandom RAND = new SecureRandom();
    private static final int OTP_LENGTH = 6;
    private static final String SUBJECT_TEMPLATE = "Here's your verification code: %s";
    private static final String MSG_TEMPLATE_TEXT = "%s is the code to complete your verification";

    // ---- Security settings. Change here, then redeploy the project. ----
    // Scope the access token must carry. "email" is already granted to every
    // app sign-in token, so no client has to be registered again. Tokens issued
    // without it (other clients, client-only tokens) are refused.
    // Leave empty to skip the scope check.
    private static final String REQUIRED_SCOPE = "email";
    // Wrong passwords allowed per user per day before the flow refuses.
    private static final int MAX_PASSWORD_FAILURES = 5;
    // Verification emails allowed per user per hour (first send and resends).
    private static final int MAX_OTP_EMAILS = 5;
    private static final int OTP_WINDOW_SECONDS = 3600;
    private static final int PASSWORD_WINDOW_SECONDS = 86400;
    private static final Object COUNTER_LOCK = new Object();
    private static final int MAX_EMAIL_LENGTH = 254;
    private static final String TOKEN_ERROR = "Access token is invalid or expired";
    private static final String KEY_PW_FAIL = "emailupd_pwfail_";
    private static final String KEY_OTP_SENT = "emailupd_otp_";

    private static JansEmailUpdate INSTANCE = null;

    public JansEmailUpdate() {
    }

    public static synchronized JansEmailUpdate getInstance() {
        if (INSTANCE == null)
            INSTANCE = new JansEmailUpdate();

        return INSTANCE;
    }

    /**
     * Finds the user the access token was issued to. The email change is applied
     * to this user only; nothing the client sends can select a different account.
     * uidHint is optional: older app builds send the username, and if it is
     * present it must be the token owner's own username.
     */
    public Map<String, Object> resolveTokenOwner(String access_token, String uidHint) {
        Map<String, Object> result = new HashMap<>();
        result.put("valid", false);
        result.put("errorMessage", TOKEN_ERROR);

        try {
            if (access_token == null || access_token.trim().isEmpty()) {
                LogUtils.log("Email update refused: no access token");
                return result;
            }
            String token = access_token.trim();

            AuthorizationGrantList authorizationGrantList = CdiUtil.bean(AuthorizationGrantList.class);
            if (authorizationGrantList == null) {
                LogUtils.log("Email update refused: grant service not available");
                return result;
            }

            AuthorizationGrant grant = authorizationGrantList.getAuthorizationGrantByAccessToken(token);
            if (grant == null) {
                LogUtils.log("Email update refused: token not found");
                return result;
            }

            AbstractToken tokenObject = grant.getAccessToken(token);
            if (tokenObject == null || !tokenObject.isValid()) {
                LogUtils.log("Email update refused: token expired or revoked");
                return result;
            }

            // Tokens issued to a client alone (no user) can never change an email.
            User tokenUser = grant.getUser();
            if (tokenUser == null || StringHelper.isEmpty(tokenUser.getUserId())) {
                LogUtils.log("Email update refused: token has no user");
                return result;
            }

            if (StringHelper.isNotEmpty(REQUIRED_SCOPE)) {
                Collection<String> scopes = grant.getScopes();
                if (scopes == null || !scopes.contains(REQUIRED_SCOPE)) {
                    LogUtils.log("Email update refused: token lacks scope % (user %)", REQUIRED_SCOPE,
                            tokenUser.getUserId());
                    return result;
                }
            }

            // Load the current record, so a disabled or deleted account is caught.
            User user = getUser(UID, tokenUser.getUserId());
            if (user == null) {
                LogUtils.log("Email update refused: token owner % not found", tokenUser.getUserId());
                return result;
            }
            String uid = user.getUserId();
            String status = getSingleValuedAttr(user, USER_STATUS);
            if (status != null && !"active".equalsIgnoreCase(status)) {
                LogUtils.log("Email update refused: user % is not active", uid);
                return result;
            }

            String hint = uidHint == null ? "" : uidHint.trim();
            // A field the client left out can arrive as the text "undefined" or "null".
            if (hint.equals("undefined") || hint.equals("null")) {
                hint = "";
            }
            if (!hint.isEmpty() && !hint.equalsIgnoreCase(uid)) {
                // Someone used their own token and named another account.
                String safeHint = hint.replaceAll("[^A-Za-z0-9._@-]", "?");
                if (safeHint.length() > 64) {
                    safeHint = safeHint.substring(0, 64);
                }
                LogUtils.log("Email update refused: token owner % asked for account %", uid, safeHint);
                return result;
            }

            result.put("valid", true);
            result.put("errorMessage", "");
            result.put(INUM_ATTR, getSingleValuedAttr(user, INUM_ATTR));
            result.put(UID, uid);
            result.put("email", getSingleValuedAttr(user, MAIL));
            result.put(LANG, getSingleValuedAttr(user, LANG));
        } catch (Exception e) {
            LogUtils.log("Email update refused: token check failed: %", e.getMessage());
            result.put("valid", false);
            result.put("errorMessage", TOKEN_ERROR);
        }

        return result;
    }

    /**
     * Step-up check before any code is sent: the current password must be correct
     * and the new address must be usable. Wrong passwords are counted per user
     * across flows, so starting a new flow does not reset the limit.
     */
    public Map<String, Object> verifyChangeRequest(String inum, String password, String newEmail) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);
        result.put("fatal", false);
        result.put("errorMessage", "Email update is not available right now");

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null) {
                result.put("fatal", true);
                return result;
            }
            String uid = user.getUserId();

            if (password == null || password.isEmpty()) {
                result.put("errorMessage", "Password is required");
                return result;
            }

            // The attempt is counted before the password is checked, so parallel
            // requests cannot all slip past the limit. A correct password clears it.
            int attempt = takeAttempt(KEY_PW_FAIL, inum, MAX_PASSWORD_FAILURES, PASSWORD_WINDOW_SECONDS);
            if (attempt < 0) {
                LogUtils.log("Email update locked for user %: too many wrong passwords", uid);
                result.put("fatal", true);
                result.put("errorMessage", "Too many attempts. Try again later.");
                return result;
            }

            AuthenticationService authenticationService = CdiUtil.bean(AuthenticationService.class);
            boolean passwordOk = authenticationService.authenticate(uid, password);
            if (!passwordOk) {
                LogUtils.log("Email update: wrong password for user % (attempt %)", uid, attempt);
                result.put("errorMessage", "Incorrect password");
                if (attempt >= MAX_PASSWORD_FAILURES) {
                    result.put("fatal", true);
                    result.put("errorMessage", "Too many attempts. Try again later.");
                }
                return result;
            }
            clearCounter(KEY_PW_FAIL, inum);

            String mail = newEmail == null ? "" : newEmail.trim().toLowerCase();
            String emailRegex = '''^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[.][A-Za-z]{2,}$''';
            if (mail.isEmpty() || mail.length() > MAX_EMAIL_LENGTH || !Pattern.compile(emailRegex).matcher(mail).matches()) {
                result.put("errorMessage", "Enter a valid email address");
                return result;
            }

            String currentMail = getSingleValuedAttr(user, MAIL);
            if (currentMail != null && currentMail.trim().equalsIgnoreCase(mail)) {
                result.put("errorMessage", "This is already your email address");
                return result;
            }

            if (getUser(MAIL, mail) != null) {
                result.put("errorMessage", "User already Registered with this email");
                return result;
            }

            result.put("ok", true);
            result.put("errorMessage", "");
            result.put("email", mail);
        } catch (Exception e) {
            // Fail closed: if the check itself breaks, nothing is changed.
            LogUtils.log("Email update: change request check failed: %", e.getMessage());
            result.put("ok", false);
            result.put("fatal", true);
            result.put("errorMessage", "Email update is not available right now");
        }

        return result;
    }

    /**
     * Sends a verification code to the new address, with a per-user cap so the
     * flow cannot be used to flood someone else's mailbox.
     */
    public Map<String, Object> issueEmailOtp(String inum, String email, String lang) {
        Map<String, Object> result = new HashMap<>();
        result.put("sent", false);

        try {
            if (takeAttempt(KEY_OTP_SENT, inum, MAX_OTP_EMAILS, OTP_WINDOW_SECONDS) < 0) {
                LogUtils.log("Email update: verification email limit reached for user %", inum);
                return result;
            }

            String code = sendEmail(email, lang);
            if (code == null || code.isEmpty()) {
                return result;
            }
            result.put("sent", true);
            result.put("code", code);
        } catch (Exception e) {
            LogUtils.log("Email update: could not send verification code: %", e.getMessage());
            result.put("sent", false);
        }

        return result;
    }

    /**
     * True only when a code was actually issued and the submitted one equals it.
     * A missing code on either side never matches.
     */
    public boolean verifyOtp(String expected, String provided) {
        if (expected == null || provided == null) {
            return false;
        }
        String given = provided.trim();
        if (expected.length() != OTP_LENGTH || given.length() != OTP_LENGTH) {
            return false;
        }
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Writes the new address to the token owner's record. Only the mail attribute
     * changes; the username and every other attribute are left as they are.
     */
    public Map<String, Object> applyEmailChange(String inum, String newEmail) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null || StringHelper.isEmpty(newEmail)) {
                return result;
            }
            // Checked again here because time has passed since the first check.
            if (getUser(MAIL, newEmail) != null) {
                LogUtils.log("Email update: address was taken before the change could be saved (user %)", inum);
                return result;
            }

            String oldEmail = getSingleValuedAttr(user, MAIL);
            user.setAttribute(MAIL, newEmail);

            UserService userService = CdiUtil.bean(UserService.class);
            user = userService.updateUser(user);
            if (user == null) {
                return result;
            }

            LogUtils.log("Email updated for user %", inum);
            result.put("ok", true);
            result.put("oldEmail", oldEmail == null ? "" : oldEmail);
        } catch (Exception e) {
            LogUtils.log("Email update: saving the new address failed: %", e.getMessage());
            result.put("ok", false);
        }

        return result;
    }

    /**
     * Tells the previous address that the email was changed and what to do if
     * the owner did not make the change. Uses the EmailUpdateNotice templates.
     */
    public String notifyOldAddress(String oldEmail, String lang) {
        if (oldEmail == null || oldEmail.trim().isEmpty()) {
            return null;
        }
        return sendUpdateMail(oldEmail.trim(), lang, true);
    }

    /**
     * Counts one attempt for this user. Returns the attempt number, or -1 when
     * the limit for the window is already used up. Counters live in the Janssen
     * cache, so they survive across flows. The lock covers one server process;
     * with several jans-auth instances a small overshoot is possible.
     */
    private int takeAttempt(String prefix, String inum, int limit, int windowSeconds) {
        synchronized (COUNTER_LOCK) {
            CacheService cacheService = CdiUtil.bean(CacheService.class);
            Object value = cacheService.get(prefix + inum);
            int used = value == null ? 0 : Integer.parseInt(value.toString());
            if (used >= limit) {
                return -1;
            }
            cacheService.put(windowSeconds, prefix + inum, String.valueOf(used + 1));
            return used + 1;
        }
    }

    private void clearCounter(String prefix, String inum) {
        CacheService cacheService = CdiUtil.bean(CacheService.class);
        cacheService.remove(prefix + inum);
    }

    public boolean passwordPolicyMatch(String userPassword) {
        String regex = '''^(?=.*[!@#$^&*])[A-Za-z0-9!@#$^&*]{6,}$'''
        Pattern pattern = Pattern.compile(regex);
        return pattern.matcher(userPassword).matches();
    }

    public boolean usernamePolicyMatch(String userName) {
        // Regex: Only alphabets (uppercase and lowercase), minimum 1 character
        String regex = '''^[A-Za-z]+$''';
        Pattern pattern = Pattern.compile(regex);
        return pattern.matcher(userName).matches();
    }

    public Map<String, String> getUserEntityByMail(String email) {
        User user = getUser(MAIL, email);
        boolean local = user != null;
        // LogUtils.log("There is % local account for %", local ? "a" : "no", email);
        logger.debug("There is {} local account for {}", local ? "a" : "no", email);

        if (local) {
            String uid = getSingleValuedAttr(user, UID);
            String inum = getSingleValuedAttr(user, INUM_ATTR);
            String name = getSingleValuedAttr(user, GIVEN_NAME);

            if (name == null) {
                name = getSingleValuedAttr(user, DISPLAY_NAME);
                if (name == null && email != null && email.contains("@")) {
                    name = email.substring(0, email.indexOf("@"));
                }
            }

            // Creating a truly modifiable map
            Map<String, String> userMap = new HashMap<>();
            userMap.put(UID, uid);
            userMap.put(INUM_ATTR, inum);
            userMap.put("name", name);
            userMap.put("email", email);

            return userMap;
        }

        return new HashMap<>();
    }

    public Map<String, String> getUserEntityByUsername(String username) {
        User user = getUser(UID, username);
        boolean local = user != null;
        LogUtils.log("There is % local account for %", local ? "a" : "no", username);

        if (local) {
            String email = getSingleValuedAttr(user, MAIL);
            String inum = getSingleValuedAttr(user, INUM_ATTR);
            String name = getSingleValuedAttr(user, GIVEN_NAME);
            String uid = getSingleValuedAttr(user, UID); // Define uid properly
            String displayName = getSingleValuedAttr(user, DISPLAY_NAME);
            String givenName = getSingleValuedAttr(user, GIVEN_NAME);
            String sn = getSingleValuedAttr(user, LAST_NAME);
            String lang = getSingleValuedAttr(user, LANG);

            if (name == null) {
                name = getSingleValuedAttr(user, DISPLAY_NAME);
                if (name == null && email != null && email.contains("@")) {
                    name = email.substring(0, email.indexOf("@"));
                }
            }
            // Creating a modifiable HashMap directly
            Map<String, String> userMap = new HashMap<>();
            userMap.put(UID, uid);
            userMap.put(INUM_ATTR, inum);
            userMap.put("name", name);
            userMap.put("email", email);
            userMap.put(DISPLAY_NAME, displayName);
            userMap.put(LAST_NAME, sn);
            userMap.put(LANG, lang);

            return userMap;
        }

        return new HashMap<>();
    }

    public String addNewUser(Map<String, String> profile) throws Exception {
        Set<String> attributes = Set.of("uid", "mail", "displayName", "givenName", "sn", "userPassword");
        User user = new User();

        attributes.forEach(attr -> {
            String val = profile.get(attr);
            if (StringHelper.isNotEmpty(val)) {
                user.setAttribute(attr, val);
            }
        });

        UserService userService = CdiUtil.bean(UserService.class);
        user = userService.addUser(user, true); // Set user status active

        if (user == null) {
            throw new EntryNotFoundException("Added user not found");
        }

        return getSingleValuedAttr(user, INUM_ATTR);
    }

    /**
     * Not used any more. The old version took the inum and the username from the
     * request, which let one account change another. Use applyEmailChange.
     */
    public String updateUser(Map<String, String> profile) throws Exception {
        throw new UnsupportedOperationException("updateUser is disabled; use applyEmailChange");
    }

    public Map<String, String> getUserEntityByInum(String inum) {
        User user = getUser(INUM_ATTR, inum);
        boolean local = user != null;
        LogUtils.log("There is % local account for %", local ? "a" : "no", inum);

        if (local) {
            String email = getSingleValuedAttr(user, MAIL);
            // String inum = getSingleValuedAttr(user, INUM_ATTR);
            String name = getSingleValuedAttr(user, GIVEN_NAME);
            String uid = getSingleValuedAttr(user, UID); // Define uid properly
            String displayName = getSingleValuedAttr(user, DISPLAY_NAME);
            String givenName = getSingleValuedAttr(user, GIVEN_NAME);
            String sn = getSingleValuedAttr(user, LAST_NAME);

            if (name == null) {
                name = getSingleValuedAttr(user, DISPLAY_NAME);
                if (name == null && email != null && email.contains("@")) {
                    name = email.substring(0, email.indexOf("@"));
                }
            }
            // Creating a modifiable HashMap directly
            Map<String, String> userMap = new HashMap<>();
            userMap.put(UID, uid);
            userMap.put(INUM_ATTR, inum);
            userMap.put("name", name);
            userMap.put("email", email);
            userMap.put(DISPLAY_NAME, displayName);
            userMap.put(LAST_NAME, sn);

            return userMap;
        }

        return new HashMap<>();
    }

    public String sendEmail(String to, String lang) {
        try {
            // Fetch SMTP configuration
            ConfigurationService configService = CdiUtil.bean(ConfigurationService.class);
            SmtpConfiguration smtpConfig = configService.getConfiguration().getSmtpConfiguration();

            if (smtpConfig == null) {
                LogUtils.log("SMTP configuration is missing.");
                return null;
            }

            // Preferred language from user profile or fallback to English
            String preferredLang = (lang != null && !lang.isEmpty())
                    ? lang.toLowerCase()
                    : "en";

            // Generate OTP
            StringBuilder otpBuilder = new StringBuilder();
            for (int i = 0; i < OTP_LENGTH; i++) {
                otpBuilder.append(RAND.nextInt(10)); // Generates 0–9
            }
            String otp = otpBuilder.toString();

            // Select correct template
            Map<String, String> templateData;
            switch (preferredLang) {
                case "ar":
                    templateData = EmailOtpAr.get(otp);
                    break;
                case "es":
                    templateData = EmailOtpEs.get(otp);
                    break;
                case "fr":
                    templateData = EmailOtpFr.get(otp);
                    break;
                case "id":
                    templateData = EmailOtpId.get(otp);
                    break;
                case "pt":
                    templateData = EmailOtpPt.get(otp);
                    break;
                default:
                    templateData = EmailOtpEn.get(otp);
                    break;
            }

            String subject = templateData.get("subject");
            String htmlBody = templateData.get("body");
            String textBody = htmlBody.replaceAll("\\<.*?\\>", ""); // crude HTML → text

            // Send signed email
            MailService mailService = CdiUtil.bean(MailService.class);
            boolean sent = mailService.sendMailSigned(
                    smtpConfig.getFromEmailAddress(),
                    smtpConfig.getFromName(),
                    to,
                    null,
                    subject,
                    textBody,
                    htmlBody);

            if (sent) {
                LogUtils.log("Localized OTP email sent successfully to %", to);
                return otp;
            } else {
                LogUtils.log("Failed to send localized OTP email to %", to);
                return null;
            }

        } catch (Exception e) {
            LogUtils.log("Failed to send OTP email: %", e.getMessage());
            return null;
        }
    }

    public String sendEmailUpdateSuccess(String to, String lang) {
        return sendUpdateMail(to, lang, false);
    }

    /**
     * Sends one of the two "email changed" emails: the success email for the
     * new address, or the security notice for the previous address. Each has
     * its own template per language under org.gluu.agama.smtp.
     */
    private String sendUpdateMail(String to, String lang, boolean oldAddressNotice) {
        try {
            // Fetch SMTP configuration
            ConfigurationService configService = CdiUtil.bean(ConfigurationService.class);
            SmtpConfiguration smtpConfig = configService.getConfiguration().getSmtpConfiguration();

            if (smtpConfig == null) {
                LogUtils.log("SMTP configuration is missing.");
                return null;
            }

            // Preferred language or fallback to English
            String preferredLang = (lang != null && !lang.isEmpty())
                    ? lang.toLowerCase()
                    : "en";

            // Pick localized email template
            Map<String, String> templateData;
            switch (preferredLang) {
                case "ar":
                    templateData = oldAddressNotice ? EmailUpdateNoticeAr.get() : EmailUpdateSuccessAr.get();
                    break;
                case "es":
                    templateData = oldAddressNotice ? EmailUpdateNoticeEs.get() : EmailUpdateSuccessEs.get();
                    break;
                case "fr":
                    templateData = oldAddressNotice ? EmailUpdateNoticeFr.get() : EmailUpdateSuccessFr.get();
                    break;
                case "id":
                    templateData = oldAddressNotice ? EmailUpdateNoticeId.get() : EmailUpdateSuccessId.get();
                    break;
                case "pt":
                    templateData = oldAddressNotice ? EmailUpdateNoticePt.get() : EmailUpdateSuccessPt.get();
                    break;
                default:
                    templateData = oldAddressNotice ? EmailUpdateNoticeEn.get() : EmailUpdateSuccessEn.get();
                    break;
            }

            String subject = templateData.get("subject");
            String htmlBody = templateData.get("body");
            String textBody = htmlBody.replaceAll("\\<.*?\\>", "");

            // Send email
            MailService mailService = CdiUtil.bean(MailService.class);
            boolean sent = mailService.sendMailSigned(
                    smtpConfig.getFromEmailAddress(),
                    smtpConfig.getFromName(),
                    to,
                    null,
                    subject,
                    textBody,
                    htmlBody);

            if (sent) {
                LogUtils.log("Localized email update success mail sent to %", to);
                return "SUCCESS";
            } else {
                LogUtils.log("Failed to send email update success mail to %", to);
                return null;
            }

        } catch (Exception e) {
            LogUtils.log("Failed to send email update success mail: %", e.getMessage());
            return null;
        }
    }

    private String getSingleValuedAttr(User user, String attribute) {
        Object value = null;
        if (attribute.equals(UID)) {
            // user.getAttribute("uid", true, false) always returns null :(
            value = user.getUserId();
        } else if (attribute.equals(USER_STATUS)) {
            // jansStatus is a field on the User object, not a custom attribute
            value = user.getStatus() != null ? user.getStatus().getValue() : null;
        } else {
            value = user.getAttribute(attribute, true, false);
        }
        return value == null ? null : value.toString();

    }

    private SmtpConfiguration getSmtpConfiguration() {
        ConfigurationService configurationService = CdiUtil.bean(ConfigurationService.class);
        SmtpConfiguration smtpConfiguration = configurationService.getConfiguration().getSmtpConfiguration();
        return smtpConfiguration;

    }

    private User getUser(String attributeName, String value) {
        UserService userService = CdiUtil.bean(UserService.class);
        return userService.getUserByAttribute(attributeName, value, true);
    }
}
