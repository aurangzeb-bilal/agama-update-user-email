package org.gluu.agama.update;

import io.jans.agama.engine.script.LogUtils;
import io.jans.as.common.model.common.User;
import io.jans.as.common.service.common.ConfigurationService;
import io.jans.as.common.service.common.UserService;
import io.jans.as.server.model.common.AbstractToken;
import io.jans.as.server.model.common.AuthorizationGrant;
import io.jans.as.server.model.common.AuthorizationGrantList;
import io.jans.as.server.service.AuthenticationService;
import io.jans.model.SmtpConfiguration;
import io.jans.service.CacheService;
import io.jans.service.MailService;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.util.StringHelper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import org.gluu.agama.smtp.*;
import org.gluu.agama.user.EmailUpdate;
import org.gluu.agama.xerobee.XerobeeClient;

public class JansEmailUpdate extends EmailUpdate {

    private static final String MAIL = "mail";
    private static final String UID = "uid";
    private static final String DISPLAY_NAME = "displayName";
    private static final String GIVEN_NAME = "givenName";
    private static final String LAST_NAME = "sn";
    private static final String INUM_ATTR = "inum";
    private static final String USER_STATUS = "jansStatus";
    private static final String LANG = "lang";

    private static final SecureRandom RAND = new SecureRandom();
    private static final int OTP_LENGTH = 6;
    private static final int MAX_EMAIL_LENGTH = 254;

    // Limits are per user and kept in the Janssen cache.
    private static final int MAX_PASSWORD_FAILURES = 5;
    private static final int PASSWORD_WINDOW_SECONDS = 86400;
    private static final int MAX_OTP_EMAILS = 5;
    private static final int OTP_WINDOW_SECONDS = 3600;
    private static final String KEY_PW_FAIL = "emailupd_pwfail_";
    private static final String KEY_OTP_SENT = "emailupd_otp_";
    private static final Object COUNTER_LOCK = new Object();

    private static final String TOKEN_ERROR = "Access token is invalid or expired";
    private static final String UNAVAILABLE = "Email update is not available right now";
    private static final String TOO_MANY_ATTEMPTS = "Too many attempts. Try again later.";

    private static JansEmailUpdate INSTANCE = null;

    public JansEmailUpdate() {
    }

    public static synchronized JansEmailUpdate getInstance() {
        if (INSTANCE == null)
            INSTANCE = new JansEmailUpdate();

        return INSTANCE;
    }

    // Returns the user the access token belongs to. The uid sent by the app is
    // optional and must match that user.
    public Map<String, Object> resolveTokenOwner(String accessToken, String uidHint) {
        Map<String, Object> result = new HashMap<>();
        result.put("valid", false);
        result.put("errorMessage", TOKEN_ERROR);

        try {
            if (accessToken == null || accessToken.trim().isEmpty()) {
                LogUtils.log("Email update refused: no access token");
                return result;
            }
            String token = accessToken.trim();

            AuthorizationGrantList grantList = CdiUtil.bean(AuthorizationGrantList.class);
            AuthorizationGrant grant = grantList.getAuthorizationGrantByAccessToken(token);
            if (grant == null) {
                LogUtils.log("Email update refused: token not found");
                return result;
            }

            AbstractToken tokenObject = grant.getAccessToken(token);
            if (tokenObject == null || !tokenObject.isValid()) {
                LogUtils.log("Email update refused: token expired or revoked");
                return result;
            }

            // Client credential tokens have no user.
            User tokenUser = grant.getUser();
            if (tokenUser == null || StringHelper.isEmpty(tokenUser.getUserId())) {
                LogUtils.log("Email update refused: token has no user");
                return result;
            }

            User user = getUser(UID, tokenUser.getUserId());
            if (user == null) {
                LogUtils.log("Email update refused: user % not found", tokenUser.getUserId());
                return result;
            }
            String uid = user.getUserId();

            String status = getSingleValuedAttr(user, USER_STATUS);
            if (status != null && !"active".equalsIgnoreCase(status)) {
                LogUtils.log("Email update refused: user % is not active", uid);
                return result;
            }

            String hint = uidHint == null ? "" : uidHint.trim();
            if (hint.equals("undefined") || hint.equals("null")) {
                hint = "";
            }
            if (!hint.isEmpty() && !hint.equalsIgnoreCase(uid)) {
                String safeHint = hint.replaceAll("[^A-Za-z0-9._@-]", "?");
                if (safeHint.length() > 64) {
                    safeHint = safeHint.substring(0, 64);
                }
                LogUtils.log("Email update refused: user % asked for account %", uid, safeHint);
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

    // Checks the current password. Failures are counted per user.
    public Map<String, Object> verifyPassword(String inum, String password) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);
        result.put("fatal", false);
        result.put("errorMessage", UNAVAILABLE);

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

            // Count the attempt first so parallel requests cannot pass the limit.
            int attempt = takeAttempt(KEY_PW_FAIL, inum, MAX_PASSWORD_FAILURES, PASSWORD_WINDOW_SECONDS);
            if (attempt < 0) {
                LogUtils.log("Email update locked for user %", uid);
                result.put("fatal", true);
                result.put("errorMessage", TOO_MANY_ATTEMPTS);
                return result;
            }

            AuthenticationService authenticationService = CdiUtil.bean(AuthenticationService.class);
            if (!authenticationService.authenticate(uid, password)) {
                LogUtils.log("Email update: wrong password for user % (attempt %)", uid, attempt);
                result.put("errorMessage", "Incorrect password");
                if (attempt >= MAX_PASSWORD_FAILURES) {
                    result.put("fatal", true);
                    result.put("errorMessage", TOO_MANY_ATTEMPTS);
                }
                return result;
            }
            clearCounter(KEY_PW_FAIL, inum);

            result.put("ok", true);
            result.put("errorMessage", "");
        } catch (Exception e) {
            LogUtils.log("Email update: password check failed: %", e.getMessage());
            result.put("ok", false);
            result.put("fatal", true);
            result.put("errorMessage", UNAVAILABLE);
        }

        return result;
    }

    // Checks the new address. The flow calls this only after verifyPassword passed.
    public Map<String, Object> verifyNewEmail(String inum, String newEmail, Map<String, String> config) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);
        result.put("fatal", false);
        result.put("errorMessage", UNAVAILABLE);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null) {
                result.put("fatal", true);
                return result;
            }
            String uid = user.getUserId();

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

            if (!emailAccepted(config, mail, uid)) {
                result.put("errorMessage", "This email address is not accepted");
                return result;
            }

            result.put("ok", true);
            result.put("errorMessage", "");
            result.put("email", mail);
        } catch (Exception e) {
            LogUtils.log("Email update: new email check failed: %", e.getMessage());
            result.put("ok", false);
            result.put("fatal", true);
            result.put("errorMessage", UNAVAILABLE);
        }

        return result;
    }

    // Screens the address with Xerobee. Skipped when Xerobee is not configured.
    private boolean emailAccepted(Map<String, String> config, String mail, String uid) {
        if (config == null || config.get("XEROBEE_URL") == null) {
            return true;
        }

        Map<String, Object> verdict = XerobeeClient.check(config, mail, null, "change_email");
        if (verdict.get("error") != null) {
            LogUtils.log("Email update: Xerobee check failed for user %: %", uid, verdict.get("error"));
        }
        if (Boolean.TRUE.equals(verdict.get("wouldBlock"))) {
            LogUtils.log("Email update: Xerobee would block the address for user %", uid);
        }

        boolean allowed = Boolean.TRUE.equals(verdict.get("allowed"));
        if (!allowed) {
            LogUtils.log("Email update: address refused for user % (%)", uid, verdict.get("emailReason"));
        }
        return allowed;
    }

    public Map<String, Object> issueEmailOtp(String inum, String email, String lang) {
        Map<String, Object> result = new HashMap<>();
        result.put("sent", false);

        try {
            if (takeAttempt(KEY_OTP_SENT, inum, MAX_OTP_EMAILS, OTP_WINDOW_SECONDS) < 0) {
                LogUtils.log("Email update: OTP email limit reached for user %", inum);
                return result;
            }

            String code = sendEmail(email, lang);
            if (code == null || code.isEmpty()) {
                return result;
            }
            result.put("sent", true);
            result.put("code", code);
        } catch (Exception e) {
            LogUtils.log("Email update: could not send OTP: %", e.getMessage());
            result.put("sent", false);
        }

        return result;
    }

    // A missing code on either side never matches.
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

    // Only the mail attribute is written.
    public Map<String, Object> applyEmailChange(String inum, String newEmail) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null || StringHelper.isEmpty(newEmail)) {
                return result;
            }
            if (getUser(MAIL, newEmail) != null) {
                LogUtils.log("Email update: address already taken (user %)", inum);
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
            LogUtils.log("Email update: saving failed: %", e.getMessage());
            result.put("ok", false);
        }

        return result;
    }

    public Map<String, String> getUserEntityByUsername(String username) {
        User user = getUser(UID, username);
        if (user == null) {
            return new HashMap<>();
        }

        String email = getSingleValuedAttr(user, MAIL);
        String displayName = getSingleValuedAttr(user, DISPLAY_NAME);
        String name = getSingleValuedAttr(user, GIVEN_NAME);
        if (name == null) {
            name = displayName;
            if (name == null && email != null && email.contains("@")) {
                name = email.substring(0, email.indexOf("@"));
            }
        }

        Map<String, String> userMap = new HashMap<>();
        userMap.put(UID, user.getUserId());
        userMap.put(INUM_ATTR, getSingleValuedAttr(user, INUM_ATTR));
        userMap.put("name", name);
        userMap.put("email", email);
        userMap.put(DISPLAY_NAME, displayName);
        userMap.put(LAST_NAME, getSingleValuedAttr(user, LAST_NAME));
        userMap.put(LANG, getSingleValuedAttr(user, LANG));
        return userMap;
    }

    public String sendEmailUpdateSuccess(String to, String lang) {
        Map<String, String> template;
        switch (normalizeLang(lang)) {
            case "ar":
                template = EmailUpdateSuccessAr.get();
                break;
            case "es":
                template = EmailUpdateSuccessEs.get();
                break;
            case "fr":
                template = EmailUpdateSuccessFr.get();
                break;
            case "id":
                template = EmailUpdateSuccessId.get();
                break;
            case "pt":
                template = EmailUpdateSuccessPt.get();
                break;
            default:
                template = EmailUpdateSuccessEn.get();
                break;
        }
        return send(to, template) ? "SUCCESS" : null;
    }

    public String notifyOldAddress(String oldEmail, String lang) {
        if (oldEmail == null || oldEmail.trim().isEmpty()) {
            return null;
        }

        Map<String, String> template;
        switch (normalizeLang(lang)) {
            case "ar":
                template = EmailUpdateNoticeAr.get();
                break;
            case "es":
                template = EmailUpdateNoticeEs.get();
                break;
            case "fr":
                template = EmailUpdateNoticeFr.get();
                break;
            case "id":
                template = EmailUpdateNoticeId.get();
                break;
            case "pt":
                template = EmailUpdateNoticePt.get();
                break;
            default:
                template = EmailUpdateNoticeEn.get();
                break;
        }
        return send(oldEmail.trim(), template) ? "SUCCESS" : null;
    }

    // Returns the generated code, or null if the email could not be sent.
    private String sendEmail(String to, String lang) {
        StringBuilder otpBuilder = new StringBuilder();
        for (int i = 0; i < OTP_LENGTH; i++) {
            otpBuilder.append(RAND.nextInt(10));
        }
        String otp = otpBuilder.toString();

        Map<String, String> template;
        switch (normalizeLang(lang)) {
            case "ar":
                template = EmailOtpAr.get(otp);
                break;
            case "es":
                template = EmailOtpEs.get(otp);
                break;
            case "fr":
                template = EmailOtpFr.get(otp);
                break;
            case "id":
                template = EmailOtpId.get(otp);
                break;
            case "pt":
                template = EmailOtpPt.get(otp);
                break;
            default:
                template = EmailOtpEn.get(otp);
                break;
        }
        return send(to, template) ? otp : null;
    }

    private boolean send(String to, Map<String, String> template) {
        try {
            ConfigurationService configService = CdiUtil.bean(ConfigurationService.class);
            SmtpConfiguration smtpConfig = configService.getConfiguration().getSmtpConfiguration();
            if (smtpConfig == null) {
                LogUtils.log("SMTP configuration is missing.");
                return false;
            }

            String subject = template.get("subject");
            String htmlBody = template.get("body");
            String textBody = htmlBody.replaceAll("\\<.*?\\>", "");

            MailService mailService = CdiUtil.bean(MailService.class);
            boolean sent = mailService.sendMailSigned(
                    smtpConfig.getFromEmailAddress(),
                    smtpConfig.getFromName(),
                    to,
                    null,
                    subject,
                    textBody,
                    htmlBody);

            if (!sent) {
                LogUtils.log("Failed to send email to %", to);
            }
            return sent;
        } catch (Exception e) {
            LogUtils.log("Failed to send email: %", e.getMessage());
            return false;
        }
    }

    private String normalizeLang(String lang) {
        return (lang != null && !lang.isEmpty()) ? lang.toLowerCase() : "en";
    }

    // Returns the attempt number, or -1 when the limit is used up.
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

    private String getSingleValuedAttr(User user, String attribute) {
        Object value = null;
        if (attribute.equals(UID)) {
            value = user.getUserId();
        } else if (attribute.equals(USER_STATUS)) {
            value = user.getStatus() != null ? user.getStatus().getValue() : null;
        } else {
            value = user.getAttribute(attribute, true, false);
        }
        return value == null ? null : value.toString();
    }

    private User getUser(String attributeName, String value) {
        UserService userService = CdiUtil.bean(UserService.class);
        return userService.getUserByAttribute(attributeName, value, true);
    }
}
