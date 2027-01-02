//! Core localization (i18n) for startup messages, config warnings, and CLI output.
//!
//! Connection hot-path logs remain English and minimal. Phrasing follows Xray-core
//! conventions (`[Info]`, `[Warning]`, `[Error]`): technical, terse, and impersonal.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU16, Ordering};

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Supported core output languages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Language {
    #[default]
    En = 0,
    Ru = 1,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "ru" => Ok(Self::Ru),
            other => bail!("unsupported language {other:?}: expected \"en\" or \"ru\""),
        }
    }

    fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Ru,
            _ => Self::En,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Language {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for Language {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Default = 0,
    Config = 1,
    Env = 2,
    Cli = 3,
}

const fn pack_state(source: Source, lang: Language) -> u16 {
    ((source as u16) << 8) | (lang as u16)
}

const fn unpack_source(packed: u16) -> u8 {
    (packed >> 8) as u8
}

const fn unpack_lang(packed: u16) -> u8 {
    (packed & 0xff) as u8
}

static ACTIVE_STATE: AtomicU16 = AtomicU16::new(pack_state(Source::Default, Language::En));

/// Sets the active language unconditionally.
pub fn set_language(lang: Language) {
    ACTIVE_STATE.store(pack_state(Source::Default, lang), Ordering::Release);
}

/// Returns the currently active language.
pub fn current_language() -> Language {
    Language::from_u8(unpack_lang(ACTIVE_STATE.load(Ordering::Acquire)))
}

fn apply_with_source(lang: Language, source: Source) {
    let target_source = source as u8;
    let desired = pack_state(source, lang);
    let mut current = ACTIVE_STATE.load(Ordering::Acquire);
    loop {
        if unpack_source(current) > target_source {
            return;
        }
        match ACTIVE_STATE.compare_exchange_weak(
            current,
            desired,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// Applies `XRUST_LANG` environment variable if set to a valid language.
pub fn init_from_env() {
    if let Ok(raw) = std::env::var("XRUST_LANG")
        && let Ok(lang) = Language::parse(&raw)
    {
        apply_with_source(lang, Source::Env);
    }
}

/// Applies language selected via CLI `--lang` (highest precedence).
pub fn set_cli_language(lang: Language) {
    apply_with_source(lang, Source::Cli);
}

/// Applies language from config `"language"` (overridden by `XRUST_LANG` and `--lang`).
pub fn set_config_language(lang: Language) {
    apply_with_source(lang, Source::Config);
}

/// Static message keys for the Xray-core style catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    CoreStarted,
    ConfigOk,
    FailedToStart,
    VersionTagline,
    SupplyConfigFile,
    HelpUsageHeader,
    HelpRustNativeCore,
}

/// Looks up a catalog message for the active language.
pub fn t(msg: Msg) -> &'static str {
    t_for(current_language(), msg)
}

/// Looks up a catalog message for an explicit language.
pub fn t_for(lang: Language, msg: Msg) -> &'static str {
    match (lang, msg) {
        (Language::En, Msg::CoreStarted) => "started",
        (Language::Ru, Msg::CoreStarted) => "запущен",

        (Language::En, Msg::ConfigOk) => "Configuration OK",
        (Language::Ru, Msg::ConfigOk) => "Конфигурация корректна",

        (Language::En, Msg::FailedToStart) => "Failed to start",
        (Language::Ru, Msg::FailedToStart) => "Ошибка запуска",

        (Language::En, Msg::VersionTagline) => "A native Rust implementation of Xray-core.",
        (Language::Ru, Msg::VersionTagline) => "Нативная реализация Xray-core на Rust.",

        (Language::En, Msg::SupplyConfigFile) => "supply a config file",
        (Language::Ru, Msg::SupplyConfigFile) => "не указан файл конфигурации",

        (Language::En, Msg::HelpUsageHeader) => "Usage:",
        (Language::Ru, Msg::HelpUsageHeader) => "Использование:",

        (Language::En, Msg::HelpRustNativeCore) => "Rust native core",
        (Language::Ru, Msg::HelpRustNativeCore) => "нативное ядро на Rust",
    }
}

/// Formats the core startup message payload (without the `[Warning] core:` prefix).
pub fn core_started(core_short: &str) -> String {
    format!("{core_short} {}", t(Msg::CoreStarted))
}

/// Formats the `xrust check` / `-test` success line.
pub fn config_ok(core_short: &str) -> String {
    format!("{core_short}: {}", t(Msg::ConfigOk))
}

/// Formats the startup failure line printed on exit code 23.
pub fn failed_to_start(error: &anyhow::Error) -> String {
    format!("{}: {error:#}", t(Msg::FailedToStart))
}

/// Formats a config warning for an unknown JSON field.
pub fn ignoring_unknown_field(what: &str, name: &str) -> String {
    match current_language() {
        Language::En => format!("{what}: ignoring unknown field {name:?}"),
        Language::Ru => format!("{what}: неизвестное поле {name:?} проигнорировано"),
    }
}

/// Formats the unknown help topic notice.
pub fn unknown_help_topic(topic: &str) -> String {
    match current_language() {
        Language::En => format!("Unknown help topic '{topic}'. Run 'xrust help' for usage."),
        Language::Ru => {
            format!("Неизвестный раздел справки '{topic}'. Справка: 'xrust help'.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static LANG_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn language_parse_and_serde() {
        assert_eq!(Language::parse("en").unwrap(), Language::En);
        assert_eq!(Language::parse("EN").unwrap(), Language::En);
        assert_eq!(Language::parse(" ru ").unwrap(), Language::Ru);
        assert!(Language::parse("de").is_err());

        let parsed: Language = serde_json::from_str("\"ru\"").unwrap();
        assert_eq!(parsed, Language::Ru);
        let serialized = serde_json::to_string(&Language::En).unwrap();
        assert_eq!(serialized, "\"en\"");
        assert!(serde_json::from_str::<Language>("\"fr\"").is_err());
    }

    #[test]
    fn precedence_cli_over_env_over_config() {
        let _guard = LANG_TEST_LOCK.lock().unwrap();
        set_language(Language::En);
        assert_eq!(current_language(), Language::En);

        set_config_language(Language::Ru);
        assert_eq!(current_language(), Language::Ru);

        apply_with_source(Language::En, Source::Env);
        assert_eq!(current_language(), Language::En);

        // Config must not override env.
        set_config_language(Language::Ru);
        assert_eq!(current_language(), Language::En);

        // CLI overrides env.
        set_cli_language(Language::Ru);
        assert_eq!(current_language(), Language::Ru);

        // Env must not override CLI.
        apply_with_source(Language::En, Source::Env);
        assert_eq!(current_language(), Language::Ru);

        // Reset to default for other tests.
        set_language(Language::En);
    }

    #[test]
    fn catalog_messages_en_and_ru() {
        let _guard = LANG_TEST_LOCK.lock().unwrap();

        set_language(Language::En);
        assert_eq!(t(Msg::CoreStarted), "started");
        assert_eq!(t(Msg::ConfigOk), "Configuration OK");
        assert_eq!(
            ignoring_unknown_field("profile", "foo"),
            "profile: ignoring unknown field \"foo\""
        );
        assert_eq!(
            core_started("XRUST Core xrust-v46"),
            "XRUST Core xrust-v46 started"
        );
        assert_eq!(
            config_ok("XRUST Core xrust-v46"),
            "XRUST Core xrust-v46: Configuration OK"
        );

        set_language(Language::Ru);
        assert_eq!(t(Msg::CoreStarted), "запущен");
        assert_eq!(t(Msg::ConfigOk), "Конфигурация корректна");
        assert_eq!(
            ignoring_unknown_field("profile", "foo"),
            "profile: неизвестное поле \"foo\" проигнорировано"
        );
        assert_eq!(
            core_started("XRUST Core xrust-v46"),
            "XRUST Core xrust-v46 запущен"
        );
        assert_eq!(
            config_ok("XRUST Core xrust-v46"),
            "XRUST Core xrust-v46: Конфигурация корректна"
        );

        set_language(Language::En);
    }
}
