// Passwords that top every public analysis of breached password dumps, plus
// the season-and-year and company-style ones that password spraying tries.
// Small on purpose: a real deployment checks against a breach corpus (for
// example the Pwned Passwords range API) instead. Lower case; compare lowered.

export const COMMON_PASSWORDS: readonly string[] = [
  "123456", "password", "123456789", "12345678", "12345", "qwerty", "123123", "111111", "abc123", "1234567",
  "password1", "1234567890", "000000", "iloveyou", "1234", "qwerty123", "admin", "welcome", "monkey", "dragon",
  "letmein", "football", "baseball", "sunshine", "princess", "master", "shadow", "superman", "michael", "654321",
  "666666", "121212", "123321", "1q2w3e4r", "1qaz2wsx", "qwertyuiop", "asdfghjkl", "zxcvbnm", "aa123456", "password123",
  "passw0rd", "p@ssw0rd", "p@ssword", "trustno1", "starwars", "whatever", "hello123", "freedom", "charlie", "jordan23",
  "batman", "access", "flower", "hottie", "loveme", "zaq12wsx", "computer", "ninja", "mustang", "pokemon",
  "secret", "summer", "winter", "spring", "autumn", "soccer", "hockey", "killer", "lovely", "cheese",
  "jennifer", "michelle", "daniel", "jessica", "ashley", "thomas", "hunter", "hunter2", "buster", "tigger",
  "pepper", "ginger", "maggie", "harley", "matrix", "orange", "banana", "chocolate", "cookie", "chelsea",
  "liverpool", "arsenal", "internet", "samsung", "google", "apple", "microsoft", "linkedin", "facebook", "twitter",
  "changeme", "default", "guest", "root", "toor", "administrator", "test", "test123", "demo", "user",
  "login", "pass", "pass123", "temp", "temp123", "qazwsx", "asdf1234", "abcd1234", "a1b2c3d4", "987654321",
  "11111111", "88888888", "1234qwer", "qwer1234", "q1w2e3r4", "q1w2e3r4t5", "1q2w3e4r5t", "1qaz2wsx3edc", "zaq1zaq1", "!qaz2wsx",
  "password!", "password1!", "password12", "password1234", "password12345", "welcome1", "welcome123", "welcome1!", "letmein1", "iloveyou1",
  "monkey123", "dragon123", "football1", "baseball1", "princess1", "sunshine1", "superman1", "qwerty1", "qwerty12", "admin123",
  "admin1234", "root123", "changeme1", "secret123", "master123", "login123", "abc12345", "abcdef", "abcdefg", "abcdefgh",
  "winter2025", "winter2026", "winter2026!", "spring2026", "spring2026!", "summer2025", "summer2026", "summer2026!", "fall2025", "autumn2026",
  "january2026", "december2025", "company123", "company2026", "welcome2026", "welcome2026!", "password2025", "password2026", "password2026!", "changeme2026",
  // Long ones: length alone doesn't make these safe.
  "passwordpassword", "qwertyuiopasdfgh", "123456789012345", "1234567890123456", "iloveyouiloveyou", "aaaaaaaaaaaaaaa", "correcthorsebatterystaple", "thequickbrownfox", "letmeinletmeinletmein", "administrator123",
];

export const COMMON_PASSWORD_SET: ReadonlySet<string> = new Set(COMMON_PASSWORDS);
