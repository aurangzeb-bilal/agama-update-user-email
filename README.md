# agama-update-user-email

Agama project for the Phi Wallet identity server (Janssen). It lets a signed-in
user change the email address on their own account.

Flow: `org.gluu.agama.update.email`

## What the flow checks

1. The account is taken from the access token. Nothing in the request can select
   another account.
2. The token must carry the `email` scope and belong to an active user.
3. The user's current password, limited to five wrong attempts per day.
4. A six-digit code sent to the new address, limited to five emails per hour.

On success only the `mail` attribute changes. The new address receives a
confirmation and the previous address receives a notice.

## Layout

- `projects/update-user-email/code` - the flow
- `projects/update-user-email/lib` - Java (compiled as Groovy) and email templates
- `projects/update-user-email/web` - page templates
- `ads.json` - Agama Lab project index

## Notes for editing

- Java under `lib/` is compiled as Groovy. Never start a line with `+`, and do not
  put `$` inside double-quoted strings.
- Do not log the access token, the password or the verification code.
- After deploying: undeploy, redeploy, restart jans-auth.

## History

Version 0.1.0 replaces 0.0.1, which accepted any valid access token together with
a username and inum supplied by the client.
