use crate::embeddings::{light_stem, tokenize};

pub fn extract_bm25_terms(content: &str, tags: &[String]) -> Vec<String> {
    let mut base = tokenize(content);
    for t in tags {
        base.extend(tokenize(t));
    }
    let mut out = Vec::with_capacity(base.len() * 2);
    let mut alpha_prev: Option<String> = None;
    for tok in base {
        let stem = light_stem(&tok);
        out.push(tok.clone());
        if stem != tok && stem.len() >= 3 {
            out.push(stem.clone());
        }
        if tok.chars().all(|c| c.is_alphabetic()) {
            if let Some(prev) = &alpha_prev {
                out.push(format!("{prev} {stem}"));
            }
            alpha_prev = Some(stem);
        } else {
            alpha_prev = None;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::embeddings::{Embedder, LocalHashEmbedder};
    use crate::turbo_index::TurboIndex;

    #[test]
    fn slab_upsert_search_and_delete_roundtrip() {
        let emb = LocalHashEmbedder::default();
        let mut idx = TurboIndex::new(emb.dim());
        let v1 = emb.embed("barnes hut quadtree spatial layout engine");
        let v2 = emb.embed("sqlite wal checkpoint durability transaction");
        idx.upsert("e1", "default", "barnes hut quadtree spatial layout engine", &["graph".into()], &v1);
        idx.upsert("e2", "default", "sqlite wal checkpoint durability transaction", &["db".into()], &v2);
        assert_eq!(idx.active_count(), 2);
        assert_eq!(idx.search_bm25_plus("barnes hut quadtree", Some("default"), 5)[0].0, "e1");
        assert_eq!(idx.search_vector(&emb.embed("quadtree spatial layout"), Some("default"), 5)[0].0, "e1");
        assert!(idx.remove("e1"));
        assert_eq!(idx.active_count(), 1);
        assert!(idx.search_bm25_plus("barnes hut quadtree", Some("default"), 5).is_empty());
    }
}
