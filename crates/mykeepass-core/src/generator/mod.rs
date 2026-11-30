//! Cryptographically secure password and diceware-style passphrase generator.
//!
//! Uses `rand::rngs::OsRng` with rejection sampling (`gen_range` / `SliceRandom`)
//! and returns secrets wrapped in [`SecretString`] so generated passwords are
//! zeroized on drop and redacted in logs.

pub mod wordlist;

use rand::Rng;
use rand::seq::SliceRandom;
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::generator::wordlist::WORDLIST;

const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?/~";
const LOOK_ALIKES: &str = "0O1lI|";

/// Output from [`generate_password`] or [`generate_passphrase`].
pub struct GeneratedSecret {
    /// Generated password or passphrase wrapped for automatic zeroization.
    pub secret: SecretString,
    /// Estimated Shannon entropy in bits based on the configured pool.
    pub entropy_bits: f64,
}

impl std::fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("secret", &"[REDACTED]")
            .field("entropy_bits", &self.entropy_bits)
            .finish()
    }
}

/// Configuration for character-based password generation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordConfig {
    /// Target character count (default `20`).
    pub length: usize,
    /// Include `A-Z`.
    pub uppercase: bool,
    /// Include `a-z`.
    pub lowercase: bool,
    /// Include `0-9`.
    pub digits: bool,
    /// Include punctuation symbols.
    pub symbols: bool,
    /// Optional additional custom characters to include in the pool.
    pub extra_chars: String,
    /// Exclude ambiguous look-alike characters (`0`, `O`, `1`, `l`, `I`, `|`).
    pub exclude_look_alikes: bool,
    /// Guarantee at least one character from every enabled character class.
    pub require_each_class: bool,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            extra_chars: String::new(),
            exclude_look_alikes: false,
            require_each_class: true,
        }
    }
}

/// Capitalization style for generated passphrases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capitalization {
    /// All words lowercase (`acorn-badge-cedar`).
    Lowercase,
    /// Title-case every word (`Acorn-Badge-Cedar`).
    TitleCase,
    /// All words uppercase (`ACORN-BADGE-CEDAR`).
    Uppercase,
    /// Randomly title-case individual words.
    RandomWord,
}

/// Configuration for diceware-style passphrase generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseConfig {
    /// Number of words (default `6`, giving 60+ bits from the 1024-word list).
    pub word_count: usize,
    /// Separator inserted between words (default `"-"`).
    pub separator: String,
    /// Word capitalization style.
    pub capitalization: Capitalization,
    /// Append a random decimal digit (`0..=9`) to one randomly chosen word.
    pub include_number: bool,
}

impl Default for PassphraseConfig {
    fn default() -> Self {
        Self {
            word_count: 6,
            separator: "-".into(),
            capitalization: Capitalization::Lowercase,
            include_number: false,
        }
    }
}

/// Generates a random password using `OsRng` according to `config`.
///
/// # Errors
/// Returns [`VaultError::InvalidGeneratorConfig`] if `length` is 0, no character
/// classes are enabled, or `length` is smaller than the number of required classes.
pub fn generate_password(config: &PasswordConfig) -> Result<GeneratedSecret, VaultError> {
    if config.length == 0 {
        return Err(VaultError::InvalidGeneratorConfig(
            "password length must be at least 1".into(),
        ));
    }

    let filter = |chars: &str| -> Vec<char> {
        chars
            .chars()
            .filter(|c| !config.exclude_look_alikes || !LOOK_ALIKES.contains(*c))
            .collect()
    };

    let mut classes: Vec<Vec<char>> = Vec::new();
    if config.uppercase {
        classes.push(filter(UPPERCASE));
    }
    if config.lowercase {
        classes.push(filter(LOWERCASE));
    }
    if config.digits {
        classes.push(filter(DIGITS));
    }
    if config.symbols {
        classes.push(filter(SYMBOLS));
    }
    if !config.extra_chars.is_empty() {
        let mut extra = filter(&config.extra_chars);
        extra.sort_unstable();
        extra.dedup();
        if !extra.is_empty() {
            classes.push(extra);
        }
    }

    classes.retain(|c| !c.is_empty());
    if classes.is_empty() {
        return Err(VaultError::InvalidGeneratorConfig(
            "at least one character class must be enabled".into(),
        ));
    }

    if config.require_each_class && config.length < classes.len() {
        return Err(VaultError::InvalidGeneratorConfig(format!(
            "password length ({}) is smaller than the number of enabled character classes ({})",
            config.length,
            classes.len()
        )));
    }

    let mut pool: Vec<char> = classes.iter().flatten().copied().collect();
    pool.sort_unstable();
    pool.dedup();

    let mut rng = rand::rngs::OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(config.length);

    if config.require_each_class {
        for class in &classes {
            let idx = rng.gen_range(0..class.len());
            chars.push(class[idx]);
        }
    }

    while chars.len() < config.length {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    chars.shuffle(&mut rng);
    let password_str: Zeroizing<String> = Zeroizing::new(chars.into_iter().collect());

    #[allow(clippy::cast_precision_loss)]
    let entropy_bits = (config.length as f64) * (pool.len() as f64).log2();

    Ok(GeneratedSecret {
        secret: SecretString::from(password_str.to_string()),
        entropy_bits,
    })
}

/// Generates a random diceware-style passphrase using `OsRng` according to `config`.
///
/// # Errors
/// Returns [`VaultError::InvalidGeneratorConfig`] if `word_count` is 0.
pub fn generate_passphrase(config: &PassphraseConfig) -> Result<GeneratedSecret, VaultError> {
    if config.word_count == 0 {
        return Err(VaultError::InvalidGeneratorConfig(
            "passphrase word_count must be at least 1".into(),
        ));
    }

    let mut rng = rand::rngs::OsRng;
    let mut words: Vec<String> = Vec::with_capacity(config.word_count);

    for _ in 0..config.word_count {
        let idx = rng.gen_range(0..WORDLIST.len());
        let raw = WORDLIST[idx];
        let formatted = match config.capitalization {
            Capitalization::Lowercase => raw.to_owned(),
            Capitalization::TitleCase => title_case(raw),
            Capitalization::Uppercase => raw.to_ascii_uppercase(),
            Capitalization::RandomWord => {
                if rng.gen_bool(0.5) {
                    title_case(raw)
                } else {
                    raw.to_owned()
                }
            }
        };
        words.push(formatted);
    }

    if config.include_number {
        let target_idx = rng.gen_range(0..words.len());
        let digit = rng.gen_range(0..10u8);
        words[target_idx].push(char::from(b'0' + digit));
    }

    let joined = Zeroizing::new(words.join(&config.separator));

    #[allow(clippy::cast_precision_loss)]
    let mut entropy_bits = (config.word_count as f64) * (WORDLIST.len() as f64).log2();
    if config.capitalization == Capitalization::RandomWord {
        #[allow(clippy::cast_precision_loss)]
        {
            entropy_bits += config.word_count as f64;
        }
    }
    if config.include_number {
        #[allow(clippy::cast_precision_loss)]
        {
            entropy_bits += (10.0_f64 * config.word_count as f64).log2();
        }
    }

    Ok(GeneratedSecret {
        secret: SecretString::from(joined.to_string()),
        entropy_bits,
    })
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(word.len());
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn wordlist_has_1024_unique_clean_words() {
        assert_eq!(WORDLIST.len(), 1024);
        let mut seen = HashSet::new();
        for word in WORDLIST {
            assert!(
                word.len() >= 3 && word.bytes().all(|b| b.is_ascii_lowercase()),
                "invalid wordlist entry: {word}"
            );
            assert!(seen.insert(word), "duplicate wordlist entry: {word}");
        }
    }

    #[test]
    fn password_generator_honors_classes_and_look_alikes() -> Result<(), VaultError> {
        let cfg = PasswordConfig {
            length: 24,
            exclude_look_alikes: true,
            ..PasswordConfig::default()
        };
        let generated = generate_password(&cfg)?;
        let pw = generated.secret.expose_secret();
        assert_eq!(pw.chars().count(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| SYMBOLS.contains(c)));
        assert!(!pw.chars().any(|c| LOOK_ALIKES.contains(c)));
        assert!(generated.entropy_bits > 120.0);
        Ok(())
    }

    #[test]
    fn password_generator_rejects_invalid_configs() {
        assert!(
            generate_password(&PasswordConfig {
                length: 0,
                ..PasswordConfig::default()
            })
            .is_err()
        );

        assert!(
            generate_password(&PasswordConfig {
                length: 2,
                require_each_class: true,
                ..PasswordConfig::default()
            })
            .is_err()
        );

        assert!(
            generate_password(&PasswordConfig {
                length: 12,
                uppercase: false,
                lowercase: false,
                digits: false,
                symbols: false,
                extra_chars: String::new(),
                exclude_look_alikes: false,
                require_each_class: false,
            })
            .is_err()
        );
    }

    #[test]
    fn passphrase_generator_formats_and_computes_entropy() -> Result<(), VaultError> {
        let cfg = PassphraseConfig {
            word_count: 6,
            separator: "-".into(),
            capitalization: Capitalization::TitleCase,
            include_number: true,
        };
        let generated = generate_passphrase(&cfg)?;
        let phrase = generated.secret.expose_secret();
        let parts: Vec<_> = phrase.split('-').collect();
        assert_eq!(parts.len(), 6);
        assert!(
            parts
                .iter()
                .all(|w| w.chars().next().is_some_and(char::is_uppercase))
        );
        assert!(phrase.chars().any(|c| c.is_ascii_digit()));
        assert!(generated.entropy_bits >= 60.0);
        Ok(())
    }
}
