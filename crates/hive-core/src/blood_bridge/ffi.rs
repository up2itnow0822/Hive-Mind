#[cfg(hive_blood_ffi)]
use std::cell::RefCell;
#[cfg(hive_blood_ffi)]
use std::ffi::CStr;
#[cfg(hive_blood_ffi)]
use std::os::raw::c_char;

#[cfg(hive_blood_ffi)]
extern "C" {
    fn blood_ffi_version() -> u32;
    fn blood_hamming_topk(
        query_words: *const u64,
        docs_words: *const u64,
        num_docs: usize,
        words_per_doc: usize,
        top_k: usize,
        out_indices: *mut u32,
        out_distances: *mut u32,
    ) -> i32;
    fn blood_cosine_i8_topk(
        query_i8: *const i8,
        docs_i8: *const i8,
        num_docs: usize,
        dim: usize,
        top_k: usize,
        out_indices: *mut u32,
        out_scores: *mut f32,
    ) -> i32;
    fn blood_hybrid_rerank(
        vec_scores: *const f32,
        bm25_scores: *const f32,
        ppr_scores: *const f32,
        pheromones: *const f32,
        tier_boosts: *const f32,
        recencies: *const f32,
        q_values: *const f32,
        num_docs: usize,
        weights: *const f32,
        top_k: usize,
        out_indices: *mut u32,
        out_scores: *mut f32,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn blood_barnes_hut_step(
        x: *mut f64,
        y: *mut f64,
        vx: *mut f64,
        vy: *mut f64,
        fx: *const f64,
        fy: *const f64,
        has_fixed: *const u8,
        radii: *const f64,
        charges: *const f64,
        num_nodes: usize,
        link_src: *const u32,
        link_dst: *const u32,
        link_dist: *const f64,
        link_str: *const f64,
        num_links: usize,
        params: *const f64,
        iterations: u32,
    ) -> i32;
    fn hive_blood_thread_enter() -> i32;
    fn hive_blood_thread_leave();
    fn hive_blood_last_trap_code() -> i32;
    fn hive_blood_last_trap_msg() -> *const c_char;
}

#[cfg(hive_blood_ffi)]
struct ThreadRegistration(bool);

#[cfg(hive_blood_ffi)]
impl Drop for ThreadRegistration {
    fn drop(&mut self) {
        if self.0 {
            unsafe { hive_blood_thread_leave() };
        }
    }
}

#[cfg(hive_blood_ffi)]
thread_local! {
    static BLOOD_THREAD_GUARD: RefCell<Option<ThreadRegistration>> = const { RefCell::new(None) };
}

#[cfg(hive_blood_ffi)]
fn ensure_blood_thread() {
    BLOOD_THREAD_GUARD.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.is_none() {
            let _ = unsafe { hive_blood_thread_enter() };
            *guard = Some(ThreadRegistration(true));
        }
    });
}

#[cfg(hive_blood_ffi)]
fn check_trap(rc: i32, op: &str) -> Result<usize, String> {
    let trap = unsafe { hive_blood_last_trap_code() };
    if trap != 0 {
        let msg_ptr = unsafe { hive_blood_last_trap_msg() };
        let msg = if msg_ptr.is_null() {
            "unknown trap".to_string()
        } else {
            unsafe { CStr::from_ptr(msg_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(format!("blood ffi {op} trapped (code={trap}): {msg}"));
    }
    if rc < 0 {
        return Err(format!("blood ffi {op} validation error (rc={rc})"));
    }
    Ok(rc as usize)
}

pub fn is_ffi_disabled_by_env() -> bool {
    std::env::var("HIVE_NO_BLOOD_FFI")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub fn ffi_version() -> Option<u32> {
    #[cfg(hive_blood_ffi)]
    {
        if is_ffi_disabled_by_env() {
            return None;
        }
        ensure_blood_thread();
        let ver = unsafe { blood_ffi_version() };
        let trap = unsafe { hive_blood_last_trap_code() };
        if trap == 0 && ver >= 1 {
            Some(ver)
        } else {
            None
        }
    }
    #[cfg(not(hive_blood_ffi))]
    {
        None
    }
}

pub fn ffi_hamming_topk(
    query_words: &[u64],
    docs_flat: &[u64],
    num_docs: usize,
    words_per_doc: usize,
    top_k: usize,
) -> Result<Vec<(u32, u32)>, String> {
    #[cfg(hive_blood_ffi)]
    {
        if num_docs == 0
            || words_per_doc == 0
            || top_k == 0
            || query_words.len() < words_per_doc
            || docs_flat.len() < num_docs.saturating_mul(words_per_doc)
        {
            return Err("invalid hamming_topk slice dimensions".into());
        }
        let k = top_k.min(num_docs);
        let mut out_idx = vec![0u32; k];
        let mut out_dist = vec![0u32; k];
        ensure_blood_thread();
        let rc = unsafe {
            blood_hamming_topk(
                query_words.as_ptr(),
                docs_flat.as_ptr(),
                num_docs,
                words_per_doc,
                k,
                out_idx.as_mut_ptr(),
                out_dist.as_mut_ptr(),
            )
        };
        let written = check_trap(rc, "blood_hamming_topk")?;
        Ok(out_idx[..written]
            .iter()
            .copied()
            .zip(out_dist[..written].iter().copied())
            .collect())
    }
    #[cfg(not(hive_blood_ffi))]
    {
        let _ = (query_words, docs_flat, num_docs, words_per_doc, top_k);
        Err("hive_blood_ffi not linked".into())
    }
}

pub fn ffi_cosine_i8_topk(
    query_i8: &[i8],
    docs_flat: &[i8],
    num_docs: usize,
    dim: usize,
    top_k: usize,
) -> Result<Vec<(u32, f32)>, String> {
    #[cfg(hive_blood_ffi)]
    {
        if num_docs == 0
            || dim == 0
            || top_k == 0
            || query_i8.len() < dim
            || docs_flat.len() < num_docs.saturating_mul(dim)
        {
            return Err("invalid cosine_i8_topk slice dimensions".into());
        }
        let k = top_k.min(num_docs);
        let mut out_idx = vec![0u32; k];
        let mut out_scores = vec![0.0_f32; k];
        ensure_blood_thread();
        let rc = unsafe {
            blood_cosine_i8_topk(
                query_i8.as_ptr(),
                docs_flat.as_ptr(),
                num_docs,
                dim,
                k,
                out_idx.as_mut_ptr(),
                out_scores.as_mut_ptr(),
            )
        };
        let written = check_trap(rc, "blood_cosine_i8_topk")?;
        Ok(out_idx[..written]
            .iter()
            .copied()
            .zip(out_scores[..written].iter().copied())
            .collect())
    }
    #[cfg(not(hive_blood_ffi))]
    {
        let _ = (query_i8, docs_flat, num_docs, dim, top_k);
        Err("hive_blood_ffi not linked".into())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ffi_hybrid_rerank(
    vec_scores: &[f32],
    bm25_scores: &[f32],
    ppr_scores: &[f32],
    pheromones: &[f32],
    tier_boosts: &[f32],
    recencies: &[f32],
    q_values: &[f32],
    weights: &[f32; 8],
    top_k: usize,
) -> Result<Vec<(u32, f32)>, String> {
    #[cfg(hive_blood_ffi)]
    {
        let n = vec_scores.len();
        if n == 0 || top_k == 0 {
            return Err("invalid hybrid_rerank length".into());
        }
        let k = top_k.min(n);
        let mut out_idx = vec![0u32; k];
        let mut out_scores = vec![0.0_f32; k];
        let opt_ptr = |s: &[f32]| -> *const f32 {
            if s.len() >= n { s.as_ptr() } else { std::ptr::null() }
        };
        ensure_blood_thread();
        let rc = unsafe {
            blood_hybrid_rerank(
                opt_ptr(vec_scores),
                opt_ptr(bm25_scores),
                opt_ptr(ppr_scores),
                opt_ptr(pheromones),
                opt_ptr(tier_boosts),
                opt_ptr(recencies),
                opt_ptr(q_values),
                n,
                weights.as_ptr(),
                k,
                out_idx.as_mut_ptr(),
                out_scores.as_mut_ptr(),
            )
        };
        let written = check_trap(rc, "blood_hybrid_rerank")?;
        Ok(out_idx[..written]
            .iter()
            .copied()
            .zip(out_scores[..written].iter().copied())
            .collect())
    }
    #[cfg(not(hive_blood_ffi))]
    {
        let _ = (
            vec_scores, bm25_scores, ppr_scores, pheromones, tier_boosts, recencies, q_values,
            weights, top_k,
        );
        Err("hive_blood_ffi not linked".into())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ffi_barnes_hut_step(
    x: &mut [f64],
    y: &mut [f64],
    vx: &mut [f64],
    vy: &mut [f64],
    fx: &[f64],
    fy: &[f64],
    has_fixed: &[u8],
    radii: &[f64],
    charges: &[f64],
    link_src: &[u32],
    link_dst: &[u32],
    link_dist: &[f64],
    link_str: &[f64],
    params: &[f64; 12],
    iterations: u32,
) -> Result<usize, String> {
    #[cfg(hive_blood_ffi)]
    {
        let n = x.len();
        let m = link_src.len();
        if n == 0 || y.len() < n || vx.len() < n || vy.len() < n || iterations == 0 {
            return Err("invalid barnes_hut_step buffers".into());
        }
        ensure_blood_thread();
        let rc = unsafe {
            blood_barnes_hut_step(
                x.as_mut_ptr(),
                y.as_mut_ptr(),
                vx.as_mut_ptr(),
                vy.as_mut_ptr(),
                if fx.len() >= n { fx.as_ptr() } else { std::ptr::null() },
                if fy.len() >= n { fy.as_ptr() } else { std::ptr::null() },
                if has_fixed.len() >= n { has_fixed.as_ptr() } else { std::ptr::null() },
                if radii.len() >= n { radii.as_ptr() } else { std::ptr::null() },
                if charges.len() >= n { charges.as_ptr() } else { std::ptr::null() },
                n,
                if m > 0 { link_src.as_ptr() } else { std::ptr::null() },
                if m > 0 { link_dst.as_ptr() } else { std::ptr::null() },
                if m > 0 { link_dist.as_ptr() } else { std::ptr::null() },
                if m > 0 { link_str.as_ptr() } else { std::ptr::null() },
                m,
                params.as_ptr(),
                iterations,
            )
        };
        check_trap(rc, "blood_barnes_hut_step")
    }
    #[cfg(not(hive_blood_ffi))]
    {
        let _ = (
            x, y, vx, vy, fx, fy, has_fixed, radii, charges, link_src, link_dst, link_dist,
            link_str, params, iterations,
        );
        Err("hive_blood_ffi not linked".into())
    }
}

pub(crate) fn run_barnes_hut_layout_ffi(
    nodes: &[super::types::BloodForceNode],
    links: &[super::types::BloodForceLink],
    config: &super::types::BloodForceConfig,
) -> Result<super::types::BloodLayoutResult, String> {
    let n = nodes.len();
    let (mut x, mut y, mut vx, mut vy) = (
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
    );
    let (mut fx, mut fy, mut has_fixed, mut radii, mut charges) = (
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
    );
    for nd in nodes {
        x.push(nd.x);
        y.push(nd.y);
        vx.push(nd.vx);
        vy.push(nd.vy);
        let pinned = nd.fx.is_some() && nd.fy.is_some();
        has_fixed.push(u8::from(pinned));
        fx.push(nd.fx.unwrap_or(0.0));
        fy.push(nd.fy.unwrap_or(0.0));
        radii.push(nd.radius);
        charges.push(nd.charge);
    }
    let (mut lsrc, mut ldst, mut ldist, mut lstr) = (
        Vec::with_capacity(links.len()),
        Vec::with_capacity(links.len()),
        Vec::with_capacity(links.len()),
        Vec::with_capacity(links.len()),
    );
    for lk in links {
        lsrc.push(lk.source as u32);
        ldst.push(lk.target as u32);
        ldist.push(lk.distance);
        lstr.push(lk.strength);
    }
    let params = [
        config.alpha,
        config.alpha_min,
        config.alpha_decay,
        config.alpha_target,
        config.velocity_decay,
        config.theta,
        config.distance_min,
        config.distance_max,
        config.center_x,
        config.center_y,
        if config.enable_center { config.center_strength } else { 0.0 },
        if config.enable_collide { config.collide_strength } else { 0.0 },
    ];
    let iters = config.iterations.max(1).min(u32::MAX as u64) as u32;
    let executed = ffi_barnes_hut_step(
        &mut x, &mut y, &mut vx, &mut vy, &fx, &fy, &has_fixed, &radii, &charges, &lsrc, &ldst,
        &ldist, &lstr, &params, iters,
    )?;
    let mut ke = 0.0;
    let mut out_nodes = Vec::with_capacity(n);
    for i in 0..n {
        ke += vx[i] * vx[i] + vy[i] * vy[i];
        out_nodes.push(super::types::BloodForceNode {
            x: x[i],
            y: y[i],
            vx: vx[i],
            vy: vy[i],
            fx: nodes[i].fx,
            fy: nodes[i].fy,
            radius: nodes[i].radius,
            charge: nodes[i].charge,
        });
    }
    let final_alpha = config.alpha * (1.0 - config.alpha_decay).powi(executed as i32);
    Ok(super::types::BloodLayoutResult {
        alpha: final_alpha,
        iterations_run: executed as u64,
        converged: final_alpha < config.alpha_min,
        kinetic_energy: ke,
        nodes: out_nodes,
    })
}
