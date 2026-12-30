use super::*;

#[test]
fn talks_to_real_blood_binary_vectors_and_rerank() {
    let bridge = BloodBridge::discover(None);
    assert_eq!(bridge.status().protocol, "ndjson-v1");
    if !bridge.is_blood_available() {
        return;
    }
    assert!(bridge.ping().unwrap());
    let (scores, eng) = bridge.batch_cosine_i8(
        &[127, 0, -127, 64],
        &[vec![127, 0, -127, 64], vec![-127, 0, 127, -64]],
        true,
    );
    assert_eq!(eng, "blood");
    assert!(scores[0] > 0.99 && scores[1] < -0.99);

    let (hm, h_eng) = bridge.batch_hamming(
        64,
        &[0xFFFF_FFFF_0000_0000],
        &[vec![0xFFFF_FFFF_0000_0000]],
        1,
        true,
    );
    assert_eq!((h_eng, hm[0].distance), ("blood", 0));

    let cands = vec![
        BloodRerankCandidate {
            id: "m1".into(),
            text: "barnes hut quadtree".into(),
            bm25_score: 0.0,
            vector_score: 0.92,
            vec_f64: vec![],
            vec_i8: vec![],
            vec_bin: vec![],
            pheromone: 1.5,
            tier: "core".into(),
            age_secs: 60.0,
            graph_hops: 0,
        },
        BloodRerankCandidate {
            id: "m2".into(),
            text: "unrelated pasta".into(),
            bm25_score: 0.0,
            vector_score: 0.10,
            vec_f64: vec![],
            vec_i8: vec![],
            vec_bin: vec![],
            pheromone: 0.0,
            tier: "working".into(),
            age_secs: 500_000.0,
            graph_hops: 3,
        },
    ];
    let (hits, r_eng) = bridge.rerank(
        "barnes hut quadtree",
        &[],
        &[],
        &[],
        0,
        2,
        &BloodRerankWeights::default(),
        &cands,
        true,
    );
    assert_eq!((r_eng, hits[0].id.as_str()), ("blood", "m1"));
    assert!(bridge.daemon_stats().is_ok());
    bridge.quit();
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
        assert_eq!(eng, "blood");
        assert_eq!((res.nodes[0].x, res.nodes[0].y), (0.0, 0.0));
        assert!(res.nodes[1].x > 10.0);
        bridge.quit();
    }
    let fb = BloodBridge::rust_only("unit-test");
    let (scores, eng) = fb.batch_cosine_i8(&[100, 0], &[vec![100, 0]], true);
    assert_eq!(eng, "rust");
    assert!((scores[0] - 1.0).abs() < 1e-6);
}
