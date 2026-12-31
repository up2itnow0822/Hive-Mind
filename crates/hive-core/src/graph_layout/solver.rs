use std::collections::HashMap;

use crate::blood_bridge::{BloodForceConfig, BloodForceLink, BloodForceNode, BloodLayoutResult};

struct QuadNode {
    cx: f64,
    cy: f64,
    half: f64,
    mass: f64,
    com_x: f64,
    com_y: f64,
    body: Option<usize>,
    children: [Option<usize>; 4],
}

impl QuadNode {
    fn new(cx: f64, cy: f64, half: f64) -> Self {
        Self { cx, cy, half, mass: 0.0, com_x: 0.0, com_y: 0.0, body: None, children: [None; 4] }
    }

    fn is_leaf(&self) -> bool {
        self.children.iter().all(|c| c.is_none())
    }

    fn quadrant(&self, x: f64, y: f64) -> usize {
        (usize::from(x >= self.cx)) | (usize::from(y >= self.cy) << 1)
    }

    fn child_bounds(&self, q: usize) -> (f64, f64, f64) {
        let h = self.half * 0.5;
        let cx = if q & 1 == 1 { self.cx + h } else { self.cx - h };
        let cy = if q & 2 == 2 { self.cy + h } else { self.cy - h };
        (cx, cy, h)
    }
}

struct Quadtree {
    nodes: Vec<QuadNode>,
}

impl Quadtree {
    fn build(bodies: &[BloodForceNode]) -> Self {
        let (mut min_x, mut max_x, mut min_y, mut max_y) =
            (f64::INFINITY, f64::NEG_INFINITY, f64::INFINITY, f64::NEG_INFINITY);
        for b in bodies {
            min_x = min_x.min(b.x);
            max_x = max_x.max(b.x);
            min_y = min_y.min(b.y);
            max_y = max_y.max(b.y);
        }
        let cx = (min_x + max_x) * 0.5;
        let cy = (min_y + max_y) * 0.5;
        let half = ((max_x - min_x).max(max_y - min_y) * 0.5).max(1.0) + 1.0;

        let mut tree = Self { nodes: Vec::with_capacity(bodies.len() * 2 + 1) };
        tree.nodes.push(QuadNode::new(cx, cy, half));
        for i in 0..bodies.len() {
            tree.insert(0, i, bodies, 0);
        }
        tree.accumulate(0);
        tree
    }

    fn insert(&mut self, node_idx: usize, body_idx: usize, bodies: &[BloodForceNode], depth: usize) {
        let (bx, by, bcharge) = (bodies[body_idx].x, bodies[body_idx].y, bodies[body_idx].charge);
        if depth >= 32 {
            let n = &mut self.nodes[node_idx];
            let new_mass = n.mass + bcharge;
            if new_mass.abs() > 1e-12 {
                n.com_x = (n.com_x * n.mass + bx * bcharge) / new_mass;
                n.com_y = (n.com_y * n.mass + by * bcharge) / new_mass;
            }
            n.mass = new_mass;
            return;
        }
        if self.nodes[node_idx].is_leaf() && self.nodes[node_idx].body.is_none() && self.nodes[node_idx].mass == 0.0 {
            let n = &mut self.nodes[node_idx];
            n.body = Some(body_idx);
            n.mass = bcharge;
            n.com_x = bx;
            n.com_y = by;
            return;
        }
        if self.nodes[node_idx].is_leaf() {
            if let Some(existing) = self.nodes[node_idx].body.take() {
                self.nodes[node_idx].mass = 0.0;
                self.nodes[node_idx].com_x = 0.0;
                self.nodes[node_idx].com_y = 0.0;
                let eq = self.nodes[node_idx].quadrant(bodies[existing].x, bodies[existing].y);
                let ec = self.ensure_child(node_idx, eq);
                self.insert(ec, existing, bodies, depth + 1);
            }
        }
        let q = self.nodes[node_idx].quadrant(bx, by);
        let child = self.ensure_child(node_idx, q);
        self.insert(child, body_idx, bodies, depth + 1);
    }

    fn ensure_child(&mut self, parent: usize, q: usize) -> usize {
        if let Some(existing) = self.nodes[parent].children[q] {
            return existing;
        }
        let (cx, cy, h) = self.nodes[parent].child_bounds(q);
        let idx = self.nodes.len();
        self.nodes.push(QuadNode::new(cx, cy, h));
        self.nodes[parent].children[q] = Some(idx);
        idx
    }

    fn accumulate(&mut self, node_idx: usize) {
        if self.nodes[node_idx].is_leaf() {
            return;
        }
        let children = self.nodes[node_idx].children;
        let (mut total_mass, mut wx, mut wy) = (0.0, 0.0, 0.0);
        for c in children.into_iter().flatten() {
            self.accumulate(c);
            let m = self.nodes[c].mass;
            total_mass += m;
            wx += self.nodes[c].com_x * m;
            wy += self.nodes[c].com_y * m;
        }
        self.nodes[node_idx].mass = total_mass;
        if total_mass.abs() > 1e-12 {
            self.nodes[node_idx].com_x = wx / total_mass;
            self.nodes[node_idx].com_y = wy / total_mass;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn force_on(
        &self,
        node_idx: usize,
        body_idx: usize,
        x: f64,
        y: f64,
        theta2: f64,
        alpha: f64,
        dmin_sq: f64,
        dmax_sq: f64,
        fx: &mut f64,
        fy: &mut f64,
    ) {
        let n = &self.nodes[node_idx];
        if n.mass.abs() < 1e-12 || (n.is_leaf() && n.body == Some(body_idx)) {
            return;
        }
        let (mut dx, mut dy) = (n.com_x - x, n.com_y - y);
        let mut l = dx * dx + dy * dy;
        let width = n.half * 2.0;

        if n.is_leaf() || (width * width < theta2 * l) {
            if l >= dmax_sq {
                return;
            }
            if l < 1e-9 {
                (dx, dy) = (1e-3, 1e-3);
                l = dx * dx + dy * dy;
            }
            if l < dmin_sq {
                l = (dmin_sq * l).sqrt();
            }
            let w = n.mass * alpha / l;
            *fx += dx * w;
            *fy += dy * w;
            return;
        }
        for c in n.children.into_iter().flatten() {
            self.force_on(c, body_idx, x, y, theta2, alpha, dmin_sq, dmax_sq, fx, fy);
        }
    }
}

fn apply_link_forces(nodes: &mut [BloodForceNode], links: &[BloodForceLink], degrees: &[usize], alpha: f64) {
    let n = nodes.len();
    for link in links {
        let (s, t) = (link.source as usize, link.target as usize);
        if s >= n || t >= n || s == t {
            continue;
        }
        let mut dx = (nodes[t].x + nodes[t].vx) - (nodes[s].x + nodes[s].vx);
        let mut dy = (nodes[t].y + nodes[t].vy) - (nodes[s].y + nodes[s].vy);
        let mut d = (dx * dx + dy * dy).sqrt();
        if d < 1e-9 {
            (dx, dy) = (1e-3, 1e-3);
            d = (dx * dx + dy * dy).sqrt();
        }
        let min_deg = degrees[s].min(degrees[t]).max(1) as f64;
        let eff_strength = if link.strength >= 0.0 { link.strength } else { 1.0 / min_deg };
        let bias = (degrees[s] as f64) / ((degrees[s] + degrees[t]).max(1) as f64);
        let l = (d - link.distance) / d * alpha * eff_strength;
        nodes[t].vx -= dx * l * bias;
        nodes[t].vy -= dy * l * bias;
        nodes[s].vx += dx * l * (1.0 - bias);
        nodes[s].vy += dy * l * (1.0 - bias);
    }
}

fn resolve_pair_collision(nodes: &mut [BloodForceNode], i: usize, j: usize, strength: f64) {
    let (xi, yi, ri) = (nodes[i].x + nodes[i].vx, nodes[i].y + nodes[i].vy, nodes[i].radius);
    let (xj, yj, rj) = (nodes[j].x + nodes[j].vx, nodes[j].y + nodes[j].vy, nodes[j].radius);
    let (mut dx, mut dy) = (xi - xj, yi - yj);
    let r_sum = ri + rj;
    let d2 = dx * dx + dy * dy;
    if d2 >= r_sum * r_sum {
        return;
    }
    if d2 < 1e-12 {
        (dx, dy) = (1e-3, 1e-3);
    }
    let d = (dx * dx + dy * dy).sqrt();
    let overlap = (r_sum - d) / d * strength;
    let r2_sum = ri * ri + rj * rj;
    let wi = if r2_sum > 1e-12 { (rj * rj) / r2_sum } else { 0.5 };
    let wj = 1.0 - wi;
    nodes[i].vx += dx * overlap * wi;
    nodes[i].vy += dy * overlap * wi;
    nodes[j].vx -= dx * overlap * wj;
    nodes[j].vy -= dy * overlap * wj;
}

fn collide_cell_neighbors(
    nodes: &mut [BloodForceNode],
    grid: &HashMap<(i64, i64), Vec<usize>>,
    i: usize,
    gx: i64,
    gy: i64,
    strength: f64,
) {
    for ox in -1..=1 {
        for oy in -1..=1 {
            let Some(bucket) = grid.get(&(gx + ox, gy + oy)) else {
                continue;
            };
            for &j in bucket {
                if j > i {
                    resolve_pair_collision(nodes, i, j, strength);
                }
            }
        }
    }
}

fn apply_collisions(nodes: &mut [BloodForceNode], strength: f64, iters: u64) {
    let n = nodes.len();
    if strength <= 0.0 || n < 2 {
        return;
    }
    let max_r = nodes.iter().map(|nd| nd.radius).fold(1.0_f64, f64::max);
    let inv = 1.0 / (max_r * 2.0 + 1.0);
    for _ in 0..iters.max(1) {
        let mut grid: HashMap<(i64, i64), Vec<usize>> = HashMap::with_capacity(n);
        for (i, nd) in nodes.iter().enumerate() {
            let gx = ((nd.x + nd.vx) * inv).floor() as i64;
            let gy = ((nd.y + nd.vy) * inv).floor() as i64;
            grid.entry((gx, gy)).or_default().push(i);
        }
        for i in 0..n {
            let gx = ((nodes[i].x + nodes[i].vx) * inv).floor() as i64;
            let gy = ((nodes[i].y + nodes[i].vy) * inv).floor() as i64;
            collide_cell_neighbors(nodes, &grid, i, gx, gy, strength);
        }
    }
}

pub fn rust_barnes_hut_layout(
    nodes_in: &[BloodForceNode],
    links: &[BloodForceLink],
    config: &BloodForceConfig,
) -> BloodLayoutResult {
    let mut nodes = nodes_in.to_vec();
    let n = nodes.len();
    if n == 0 {
        return BloodLayoutResult { alpha: config.alpha, iterations_run: 0, converged: true, kinetic_energy: 0.0, nodes };
    }
    for nd in &mut nodes {
        if let Some(px) = nd.fx { nd.x = px; nd.vx = 0.0; }
        if let Some(py) = nd.fy { nd.y = py; nd.vy = 0.0; }
    }
    let mut degrees = vec![0usize; n];
    for link in links {
        let (s, t) = (link.source as usize, link.target as usize);
        if s < n && t < n && s != t {
            degrees[s] += 1;
            degrees[t] += 1;
        }
    }

    let mut alpha = config.alpha;
    let vel_mult = 1.0 - config.velocity_decay.clamp(0.0, 1.0);
    let dmin_sq = config.distance_min * config.distance_min;
    let dmax_sq = config.distance_max * config.distance_max;
    let theta2 = (if config.theta > 0.0 { config.theta } else { 0.9 }).powi(2);

    let mut iters_run = 0u64;
    let mut converged = false;
    for _ in 0..config.iterations {
        if alpha < config.alpha_min && config.alpha_target <= config.alpha_min {
            converged = true;
            break;
        }
        alpha += (config.alpha_target - alpha) * config.alpha_decay;
        let qt = Quadtree::build(&nodes);
        for i in 0..n {
            let (mut fx, mut fy) = (0.0, 0.0);
            qt.force_on(0, i, nodes[i].x, nodes[i].y, theta2, alpha, dmin_sq, dmax_sq, &mut fx, &mut fy);
            nodes[i].vx += fx;
            nodes[i].vy += fy;
        }
        apply_link_forces(&mut nodes, links, &degrees, alpha);
        if config.enable_center && config.center_strength > 0.0 {
            let pull = config.center_strength * alpha;
            for nd in &mut nodes {
                nd.vx += (config.center_x - nd.x) * pull;
                nd.vy += (config.center_y - nd.y) * pull;
            }
        }
        if config.enable_collide {
            apply_collisions(&mut nodes, config.collide_strength, config.collide_iterations);
        }
        for nd in &mut nodes {
            if let Some(px) = nd.fx { nd.x = px; nd.vx = 0.0; } else { nd.vx *= vel_mult; nd.x += nd.vx; }
            if let Some(py) = nd.fy { nd.y = py; nd.vy = 0.0; } else { nd.vy *= vel_mult; nd.y += nd.vy; }
        }
        iters_run += 1;
        if alpha < config.alpha_min {
            converged = true;
            break;
        }
    }

    let ke: f64 = nodes.iter().map(|nd| nd.vx * nd.vx + nd.vy * nd.vy).sum();
    BloodLayoutResult { alpha, iterations_run: iters_run, converged, kinetic_energy: ke, nodes }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_barnes_hut_respects_pinned_nodes_and_repulsion() {
        let nodes = vec![
            BloodForceNode { x: 0.0, y: 0.0, vx: 0.0, vy: 0.0, fx: Some(0.0), fy: Some(0.0), radius: 8.0, charge: -40.0 },
            BloodForceNode { x: 5.0, y: 0.0, vx: 0.0, vy: 0.0, fx: None, fy: None, radius: 8.0, charge: -40.0 },
        ];
        let cfg = BloodForceConfig { iterations: 30, ..Default::default() };
        let res = rust_barnes_hut_layout(&nodes, &[], &cfg);
        assert_eq!((res.nodes[0].x, res.nodes[0].y), (0.0, 0.0));
        assert!(res.nodes[1].x > 5.0);
    }
}
