use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::embeddings::Embedder;
use crate::engram::sha256_hex_str;
use crate::store::HiveStore;

pub(crate) struct LruVecCache {
    capacity: usize,
    map: HashMap<String, Vec<f32>>,
    order: VecDeque<String>,
}

impl LruVecCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<Vec<f32>> {
        self.map.get(key).cloned()
    }

    pub(crate) fn insert(&mut self, key: String, val: Vec<f32>) {
        if self.map.contains_key(&key) {
            self.map.insert(key, val);
            return;
        }
        while self.map.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, val);
    }
}

/// Content-addressed LRU + optional SQLite persistent `embedding_cache` wrapper for any `Embedder`.
pub struct CachedEmbedder<E: Embedder> {
    inner: E,
    lru: Mutex<LruVecCache>,
    store: Mutex<Option<Arc<HiveStore>>>,
}

impl<E: Embedder> CachedEmbedder<E> {
    pub fn new(inner: E, capacity: usize) -> Self {
        Self {
            inner,
            lru: Mutex::new(LruVecCache::new(capacity)),
            store: Mutex::new(None),
        }
    }

    pub fn attach_store(&self, store: Arc<HiveStore>) {
        if let Ok(mut guard) = self.store.lock() {
            *guard = Some(store);
        }
    }

    pub fn inner(&self) -> &E {
        &self.inner
    }

    fn cache_key(&self, text: &str) -> String {
        sha256_hex_str(&format!("{}\x1f{}", self.inner.model_id(), text))
    }

    fn lookup_cached(&self, key: &str) -> Option<Vec<f32>> {
        if let Ok(lru) = self.lru.lock() {
            if let Some(v) = lru.get(key) {
                return Some(v);
            }
        }
        let store_opt = self.store.lock().ok().and_then(|g| g.clone());
        if let Some(store) = store_opt {
            if let Ok(Some(v)) = store.get_cached_embedding(self.inner.model_id(), key) {
                if let Ok(mut lru) = self.lru.lock() {
                    lru.insert(key.to_string(), v.clone());
                }
                return Some(v);
            }
        }
        None
    }

    fn store_cached(&self, key: String, vec: &[f32]) {
        if let Ok(mut lru) = self.lru.lock() {
            lru.insert(key.clone(), vec.to_vec());
        }
        let store_opt = self.store.lock().ok().and_then(|g| g.clone());
        if let Some(store) = store_opt {
            let _ = store.put_cached_embedding(self.inner.model_id(), &key, vec);
        }
    }
}

impl<E: Embedder> Embedder for CachedEmbedder<E> {
    fn dim(&self) -> usize {
        self.inner.dim()
    }

    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        let key = self.cache_key(text);
        if let Some(hit) = self.lookup_cached(&key) {
            return hit;
        }
        let vec = self.inner.embed(text);
        self.store_cached(key, &vec);
        vec
    }

    fn embed_query(&self, text: &str) -> Vec<f32> {
        let key = self.cache_key(&format!("q:{text}"));
        if let Some(hit) = self.lookup_cached(&key) {
            return hit;
        }
        let vec = self.inner.embed_query(text);
        self.store_cached(key, &vec);
        vec
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        let mut results: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        let mut misses: Vec<(usize, String, &str)> = Vec::new();
        for (i, &t) in texts.iter().enumerate() {
            let key = self.cache_key(t);
            if let Some(hit) = self.lookup_cached(&key) {
                results[i] = Some(hit);
            } else {
                misses.push((i, key, t));
            }
        }
        if !misses.is_empty() {
            let miss_texts: Vec<&str> = misses.iter().map(|(_, _, t)| *t).collect();
            let computed = self.inner.embed_batch(&miss_texts);
            for ((idx, key, _), vec) in misses.into_iter().zip(computed.into_iter()) {
                self.store_cached(key, &vec);
                results[idx] = Some(vec);
            }
        }
        results
            .into_iter()
            .map(|opt| opt.unwrap_or_else(|| vec![0.0_f32; self.dim()]))
            .collect()
    }
}
