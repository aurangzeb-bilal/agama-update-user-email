# agama-update-user-email

Agama project for the Phi Wallet Janssen server. Lets a signed-in user change
their own email address.

Flow: `org.gluu.agama.update.email`

## Steps

1. Access token. The account is taken from the token.
2. Current password and the new email.
3. OTP sent to the new email.

Limits per user: 5 wrong passwords per day, 5 OTP emails per hour.

## Layout

- `projects/update-user-email/code` - flow
- `projects/update-user-email/lib` - Java and email templates
- `projects/update-user-email/web` - page templates

## Notes

- Java in `lib/` is compiled as Groovy. Do not start a line with `+`.
- After deploying: undeploy, redeploy, restart jans-auth.
