use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchConfig {
    pub index_path: PathBuf,
    pub writer_memory_bytes: usize,
    pub commit_every_n_ops: usize,
    pub commit_every_ms: u64,
    pub max_results: usize,
    pub enable_highlighting: bool,
    pub enable_facets: bool,
    pub languages: Vec<LanguageConfig>,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            index_path: PathBuf::from(".jwst/search_index"),
            writer_memory_bytes: 256 * 1024 * 1024, // 256MB
            commit_every_n_ops: 1000,
            commit_every_ms: 2000,
            max_results: 100,
            enable_highlighting: true,
            enable_facets: true,
            languages: vec![
                LanguageConfig::english(),
                LanguageConfig::chinese(),
                LanguageConfig::japanese(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageConfig {
    pub code: String,
    pub name: String,
    pub tokenizer: TokenizerType,
    pub enable_stemming: bool,
    pub enable_stop_words: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TokenizerType {
    Standard,
    Whitespace,
    Jieba,   // Chinese
    Lindera, // Japanese
    Custom(String),
}

impl LanguageConfig {
    pub fn english() -> Self {
        Self {
            code: "en".to_string(),
            name: "English".to_string(),
            tokenizer: TokenizerType::Standard,
            enable_stemming: true,
            enable_stop_words: true,
        }
    }

    pub fn chinese() -> Self {
        Self {
            code: "zh".to_string(),
            name: "Chinese".to_string(),
            tokenizer: TokenizerType::Jieba,
            enable_stemming: false,
            enable_stop_words: false,
        }
    }

    pub fn japanese() -> Self {
        Self {
            code: "ja".to_string(),
            name: "Japanese".to_string(),
            tokenizer: TokenizerType::Lindera,
            enable_stemming: false,
            enable_stop_words: false,
        }
    }
}

impl SearchConfig {
    pub fn builder() -> SearchConfigBuilder {
        SearchConfigBuilder::default()
    }
}

#[derive(Default)]
pub struct SearchConfigBuilder {
    config: SearchConfig,
}

impl SearchConfigBuilder {
    pub fn index_path(mut self, path: PathBuf) -> Self {
        self.config.index_path = path;
        self
    }

    pub fn writer_memory(mut self, bytes: usize) -> Self {
        self.config.writer_memory_bytes = bytes;
        self
    }

    pub fn commit_frequency(mut self, ops: usize, ms: u64) -> Self {
        self.config.commit_every_n_ops = ops;
        self.config.commit_every_ms = ms;
        self
    }

    pub fn max_results(mut self, max: usize) -> Self {
        self.config.max_results = max;
        self
    }

    pub fn highlighting(mut self, enable: bool) -> Self {
        self.config.enable_highlighting = enable;
        self
    }

    pub fn facets(mut self, enable: bool) -> Self {
        self.config.enable_facets = enable;
        self
    }

    pub fn add_language(mut self, lang: LanguageConfig) -> Self {
        self.config.languages.push(lang);
        self
    }

    pub fn build(self) -> SearchConfig {
        self.config
    }
}
