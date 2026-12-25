# Security policy

## Intended use
Education on your own machine. Test only systems you own or have written permission to test.

## Controls in the secured app
Parameterized SQL; Jinja autoescaping; CSRF tokens; ownership and role checks; hashed passwords (Werkzeug); revocable server-side sessions with 30 minute idle timeout; login lockout; emailed one-time codes at registration (hashed, 10 minute expiry, 5 attempts, send limits); input limits; CSP and related headers; generic errors.

## Known limitations
- Lockout is per address and username, so it does not stop distributed guessing.
- No login multi-factor authentication or password reset. Email is verified only at registration; the CSRF demo can change it later without a new code.
- No password change screen; the production admin password is set on first start.
- SQLite suits a single small instance.
- Expired session rows are removed when presented again, not on a schedule.
- The lab's CSP limits script network access but it remains vulnerable code. Stop it when finished.

## Reporting
Open a private security advisory on the GitHub repository. Flaws inside `lab/` are intentional.
