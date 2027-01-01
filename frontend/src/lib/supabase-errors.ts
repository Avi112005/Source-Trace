/** A sign-in problem whose message is safe and useful to show the visitor. */
export class AuthError extends Error {
  constructor(message = "Couldn't start a secure session.") {
    super(message);
    this.name = "AuthError";
  }
}
