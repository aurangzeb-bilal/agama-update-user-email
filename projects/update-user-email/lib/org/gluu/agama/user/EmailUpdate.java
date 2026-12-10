package org.gluu.agama.user;

import java.util.Map;
import org.gluu.agama.update.JansEmailUpdate;

public abstract class EmailUpdate {

    public abstract Map<String, Object> resolveTokenOwner(String accessToken, String uidHint);

    public abstract Map<String, String> getUserEntityByUsername(String username);

    public abstract Map<String, Object> verifyPassword(String inum, String password);

    public abstract Map<String, Object> verifyNewEmail(String inum, String newEmail, Map<String, String> config);

    public abstract Map<String, Object> issueEmailOtp(String inum, String email, String lang);

    public abstract boolean verifyOtp(String expected, String provided);

    public abstract Map<String, Object> applyEmailChange(String inum, String newEmail);

    public abstract String sendEmailUpdateSuccess(String to, String lang);

    public abstract String notifyOldAddress(String oldEmail, String lang);

    public static EmailUpdate getInstance() {
        return JansEmailUpdate.getInstance();
    }
}
