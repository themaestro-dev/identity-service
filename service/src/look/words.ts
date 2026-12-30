/**
 * The words the service writes itself on its sign-in page, in the errors of a sign-in and in the page's
 * frame, in the application's language (maestro ADR-0101 §8, US-0576). A look's words are the
 * application's own and are never translated; the set-password page is English. No I/O.
 */

export const LANGUAGES = ['en', 'nl'] as const;
export type Language = (typeof LANGUAGES)[number];

/** The language of an application's pages: Dutch where it says so, else English. */
export const languageOf = (application?: { language?: string }): Language => (application?.language === 'nl' ? 'nl' : 'en');

interface Words {
  signIn: string;
  email: string;
  password: string;
  submit: string;
  google: string;
  withPassword: string;
  preview: string;
  /** Around the application's name, which is already escaped. */
  signingInTo: (name: string) => string;
  providedBy: string;
  /** Between the realm's name and the host the page is served on. */
  at: string;
  /**
   * The page of somebody a sign-up policy turned away (maestro ADR-0101 §4). The three sentences are the
   * ones an operator did not write; each takes the application's registered name, not yet escaped.
   */
  refused: {
    title: string;
    week_full: (name: string) => string;
    full: (name: string) => string;
    paused: (name: string) => string;
    nothingKept: string;
    /** Around the application's name, which is already escaped. */
    back: (name: string) => string;
  };
}

export const WORDS: Record<Language, Words> = {
  en: {
    signIn: 'Sign in',
    email: 'Email',
    password: 'Password',
    submit: 'Sign in',
    google: 'Continue with Google',
    withPassword: 'Sign in with your email and password',
    preview: 'Preview: nobody can sign in here, and nothing is saved.',
    signingInTo: (name) => `Signing in to <strong>${name}</strong>`,
    providedBy: 'Sign-in is provided by',
    at: ' at ',
    refused: {
      title: 'No place yet',
      week_full: (name) => `${name} is full this week. Try again on Monday.`,
      full: () => 'All places are taken.',
      paused: () => 'Sign-up is paused for now.',
      nothingKept: 'No account was made and nothing was kept.',
      back: (name) => `Back to ${name}`
    }
  },
  nl: {
    signIn: 'Inloggen',
    email: 'E-mailadres',
    password: 'Wachtwoord',
    submit: 'Inloggen',
    google: 'Verder met Google',
    withPassword: 'Inloggen met e-mail en wachtwoord',
    preview: 'Voorbeeld: hier kan niemand inloggen en er wordt niets bewaard.',
    signingInTo: (name) => `Je logt in bij <strong>${name}</strong>.`,
    providedBy: 'Inloggen wordt verzorgd door',
    at: ' · ',
    refused: {
      title: 'Nog geen plek',
      week_full: (name) => `Deze week is ${name} vol. Probeer het maandag opnieuw.`,
      full: () => 'Alle plekken zijn bezet.',
      paused: () => 'Aanmelden is even gepauzeerd.',
      nothingKept: 'Er is geen account gemaakt en we hebben niets van je bewaard.',
      back: (name) => `Terug naar ${name}`
    }
  }
};

const EXPIRED_NL = 'Deze inlogpoging is niet meer geldig. Ga terug naar de toepassing en probeer het opnieuw.';

/** The errors a person can meet while signing in, by the sentence the server raises them with. */
const ERRORS_NL: Record<string, string> = {
  'Invalid credentials': 'Onjuist e-mailadres of wachtwoord.',
  'Account is temporarily locked': 'Dit account is tijdelijk geblokkeerd. Probeer het later opnieuw.',
  'Login session is invalid or expired': EXPIRED_NL,
  'Authorization state is invalid or expired': EXPIRED_NL,
  'This authorization does not use local login': EXPIRED_NL,
  // Google sends a person who cancels back with no code.
  'Missing code or state on callback': 'Het inloggen met Google is niet afgemaakt. Ga terug naar de toepassing en probeer het opnieuw.',
  'Too many requests, retry shortly': 'Te veel pogingen. Probeer het zo meteen opnieuw.',
  'Local login is disabled on this service': 'Inloggen met een wachtwoord staat uit.'
};

/** An error's sentence in the page's language; one with no translation stays as it is. */
export const errorIn = (language: Language, message: string): string =>
  (language === 'nl' && Object.hasOwn(ERRORS_NL, message) ? ERRORS_NL[message] : message);
