use super::*;

#[test]
fn blood_ffi_works_from_foreign_thread() {
    let bridge = BloodBridge::discover(None);
    if !bridge.is_ffi_available() {
        return;
    }
    let st = bridge.status();
    assert_eq!(st.active_backend, "blood_ffi");
    assert_eq!(st.ffi_version, Some(1));
    assert_eq!(st.protocol, "c-abi-staticlib-v1");

    let handle = std::thread::spawn(|| {
        let b = BloodBridge::discover(None);
        let hm = b
            .ffi_hamming_slab(&[0xFFFF_FFFF_0000_0000], &[0xFFFF_FFFF_0000_0000, 0x0], 2, 1, 2)
            .expect("ffi_hamming_slab must succeed");
        assert_eq!((hm[0], hm[1]), ((0, 0), (1, 32)));

        let q = [127i8, 0, -127, 64, 127, 0, -127, 64, 127, 0, -127, 64, 127, 0, -127, 64];
        let mut docs = Vec::with_capacity(32);
        docs.extend_from_slice(&q);
        docs.extend(q.iter().map(|&x| -x));
        let cos = b.ffi_cosine_i8_slab(&q, &docs, 2, 16, 2).expect("ffi_cosine_i8_slab must succeed");
        assert_eq!((cos[0].0, cos[1].0), (0, 1));
        assert!(cos[0].1 > 0.99 && cos[1].1 < -0.99);

        let rr = b
            .ffi_hybrid_rerank_flat(
                &[0.9, 0.1], &[0.8, 0.2], &[0.5, 0.0], &[0.2, 0.0],
                &[1.0, 0.2], &[0.9, 0.1], &[0.8, 0.3],
                &[0.3, 0.3, 0.15, 0.05, 0.05, 0.05, 0.1, 0.0], 2,
            )
            .expect("ffi_hybrid_rerank_flat must succeed");
        assert_eq!(rr[0].0, 0);
        let s = b.status();
        assert!(s.ffi_calls >= 3 && s.stats.batch_hamming >= 1 && s.stats.batch_cosine_i8 >= 1 && s.stats.reranks >= 1);
        assert_eq!(s.stats.errors, 0);
    });
    handle.join().unwrap();
}

#[test]
fn talks_to_real_blood_binary_vectors_and_rerank() {
    let ndjson_bridge = BloodBridge::discover(None).with_ffi_enabled(false);
    if !ndjson_bridge.is_blood_available() {
        return;
    }
    assert_eq!(ndjson_bridge.status().protocol, "ndjson-v1");
    assert!(ndjson_bridge.ping().unwrap());
    let (scores, eng) = ndjson_bridge.batch_cosine_i8(
        &[127, 0, -127, 64],
        &[vec![127, 0, -127, 64], vec![-127, 0, 127, -64]],
        true,
    );
    assert_eq!(eng, "blood");
    assert!(scores[0] > 0.99 && scores[1] < -0.99);

    let (hm, h_eng) = ndjson_bridge.batch_hamming(
        64, &[0xFFFF_FFFF_0000_0000], &[vec![0xFFFF_FFFF_0000_0000]], 1, true,
    );
    assert_eq!((h_eng, hm[0].distance), ("blood", 0));

    let cands = vec![
        BloodRerankCandidate {
            id: "m1".into(), text: "barnes hut quadtree".into(), bm25_score: 0.0, vector_score: 0.92,
            vec_f64: vec![], vec_i8: vec![], vec_bin: vec![], pheromone: 1.5,
            tier: "core".into(), age_secs: 60.0, graph_hops: 0,
        },
        BloodRerankCandidate {
            id: "m2".into(), text: "unrelated pasta".into(), bm25_score: 0.0, vector_score: 0.10,
            vec_f64: vec![], vec_i8: vec![], vec_bin: vec![], pheromone: 0.0,
            tier: "working".into(), age_secs: 500_000.0, graph_hops: 3,
        },
    ];
    let (hits, r_eng) = ndjson_bridge.rerank(
        "barnes hut quadtree", &[], &[], &[], 0, 2, &BloodRerankWeights::default(), &cands, true,
    );
    assert_eq!((r_eng, hits[0].id.as_str()), ("blood", "m1"));
    assert!(ndjson_bridge.daemon_stats().is_ok());
    ndjson_bridge.quit();
}

#[test]
fn blood_layout_and_rust_fallback_work_deterministically() {
    let bridge = BloodBridge::discover(None);
    if bridge.is_blood_available() {
        let nodes = vec![
            BloodForceNode {
                x: 0.0,
                y: 0.0,
                vx: 0.0,
                vy: 0.0,
                fx: Some(0.0),
                fy: Some(0.0),
                radius: 8.0,
                charge: -30.0,
            },
            BloodForceNode {
                x: 10.0,
                y: 0.0,
                vx: 0.0,
                vy: 0.0,
                fx: None,
                fy: None,
                radius: 8.0,
                charge: -30.0,
            },
        ];
        let links = vec![BloodForceLink {
            source: 0,
            target: 1,
            distance: 40.0,
            strength: 0.5,
        }];
        let cfg = BloodForceConfig {
            iterations: 25,
            ..Default::default()
        };
        let (res, eng) = bridge.layout(&nodes, &links, &cfg, true);
        assert!(eng == "blood_ffi" || eng == "blood_ndjson", "unexpected engine {eng}");
        assert_eq!((res.nodes[0].x, res.nodes[0].y), (0.0, 0.0));
        assert!(res.nodes[1].x > 10.0);
        bridge.quit();
    }
    let fb = BloodBridge::rust_only("unit-test");
    let (scores, eng) = fb.batch_cosine_i8(&[100, 0], &[vec![100, 0]], true);
    assert_eq!(eng, "rust");
    assert!((scores[0] - 1.0).abs() < 1e-6);
}
