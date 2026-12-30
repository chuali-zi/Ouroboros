package bridge

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	// infinityCap is used for structural super-sink wiring edges that should not be cut
	// when a real defensive control edge exists on the path.
	infinityCap = 100000
)

// CutResult holds the exact minimum s-t cut produced by Edmonds-Karp max-flow.
type CutResult struct {
	MaxFlow     int          `json:"max_flow"`
	ChokePoints []ChokePoint `json:"choke_points"`
	SourceSide  []string     `json:"source_side"`
	SinkSide    []string     `json:"sink_side"`
}

// BuildAttackGraph constructs a deterministic flow network from SuperSource ("entry:internet")
// through assets and verified findings to crown jewels and SuperSink ("sink:crown_jewels").
func BuildAttackGraph(assets []Asset, verified []Finding) []Edge {
	if len(verified) == 0 {
		return nil
	}

	assetTier := make(map[string]int, len(assets))
	for _, a := range assets {
		tier := a.CrownJewelTier
		if tier <= 0 {
			tier = 2
		}
		assetTier[a.ID] = tier
	}

	// Sort findings deterministically by FindingID so edge order is repeatable.
	ordered := slices.Clone(verified)
	slices.SortFunc(ordered, func(a, b Finding) int {
		return strings.Compare(a.ID, b.ID)
	})

	// Track per-asset findings so we can wire shared asset -> crown choke points cleanly.
	type assetGroup struct {
		entryFindings []Finding
		chokeFindings []Finding
	}
	groups := make(map[string]*assetGroup)
	for _, f := range ordered {
		aid := f.AssetID
		if aid == "" {
			if f.Host != "" {
				aid = f.Host
			} else {
				aid = "default"
			}
		}
		g := groups[aid]
		if g == nil {
			g = &assetGroup{}
			groups[aid] = g
		}
		if f.ActionClass == ActionChokePointCut {
			g.chokeFindings = append(g.chokeFindings, f)
		} else {
			g.entryFindings = append(g.entryFindings, f)
		}
	}

	var edges []Edge
	for _, aid := range sortedKeys(groups) {
		g := groups[aid]
		assetNode := "asset:" + aid
		crownNode := "crown:" + aid

		// Entry-layer findings connect SuperSource -> assetNode directly with their remediation cost.
		for _, f := range g.entryFindings {
			cost := f.FrictionCost
			if cost <= 0 {
				cost = frictionCostForFinding(f)
			}
			edges = append(edges, Edge{
				ID:          "edge-" + f.ID,
				From:        SuperSource,
				To:          assetNode,
				FindingID:   f.ID,
				Layer:       layerForAction(f.ActionClass),
				Capacity:    cost,
				ActionClass: f.ActionClass,
				RoutePath:   f.RoutePath,
				Description: fmt.Sprintf("%s on %s (%s)", f.ActionClass, f.RoutePath, f.ID),
			})
		}

		// If an asset only has choke_point_cut findings (no separate entry finding),
		// wire an unmitigated ingress edge SuperSource -> assetNode so the cut falls
		// on the lower-cost choke point between assetNode and crownNode.
		if len(g.entryFindings) == 0 && len(g.chokeFindings) > 0 {
			edges = append(edges, Edge{
				ID:          "ingress-" + aid,
				From:        SuperSource,
				To:          assetNode,
				Layer:       "ingress_exposure",
				Capacity:    16,
				ActionClass: ActionShadowDivert,
				Description: fmt.Sprintf("External exposure to %s", aid),
			})
		}

		// Choke-point findings represent egress/IAM/RBAC boundaries between asset and crown jewel.
		if len(g.chokeFindings) > 0 {
			for _, f := range g.chokeFindings {
				cost := f.FrictionCost
				if cost <= 0 {
					cost = 4
				}
				edges = append(edges, Edge{
					ID:          "edge-" + f.ID,
					From:        assetNode,
					To:          crownNode,
					FindingID:   f.ID,
					Layer:       layerForAction(f.ActionClass),
					Capacity:    cost,
					ActionClass: f.ActionClass,
					RoutePath:   f.RoutePath,
					Description: fmt.Sprintf("Choke-point boundary for %s (%s)", f.VulnType, f.ID),
				})
			}
		} else {
			// Shared asset-level boundary cost: allows Edmonds-Karp to prefer a single
			// shared egress/segmentation choke when >= 3 entry findings converge on one asset,
			// while picking individual surgical controls when 1-2 findings exist.
			sharedCost := 14
			if tier := assetTier[aid]; tier == 1 {
				sharedCost = 12
			}
			edges = append(edges, Edge{
				ID:          "boundary-" + aid,
				From:        assetNode,
				To:          crownNode,
				Layer:       "egress_or_iam_boundary",
				Capacity:    sharedCost,
				ActionClass: ActionChokePointCut,
				Description: fmt.Sprintf("Shared segmentation/egress boundary protecting %s", aid),
			})
		}

		// Wire crownNode -> SuperSink with structural high capacity.
		edges = append(edges, Edge{
			ID:          "sink-" + aid,
			From:        crownNode,
			To:          SuperSink,
			Layer:       "crown_jewel_terminal",
			Capacity:    infinityCap,
			Description: fmt.Sprintf("Crown jewel terminal for %s", aid),
		})
	}

	return edges
}

func layerForAction(action string) string {
	switch action {
	case ActionShadowDivert:
		return "gateway_shadow_divert"
	case ActionVirtualPatch:
		return "gateway_virtual_patch"
	case ActionChokePointCut:
		return "iam_or_egress_chokepoint"
	case ActionCodeFixMandatory:
		return "application_code_fix"
	default:
		return "defense_control"
	}
}

type resEdge struct {
	to      int
	rev     int
	cap     int
	origIdx int // >= 0 for forward original edges, -1 for reverse residual edges
}

// SolveMinCut runs pure-Go Edmonds-Karp BFS max-flow / min-cut on the directed flow network
// and returns deterministically sorted choke points and S/T partition sets.
func SolveMinCut(edges []Edge, source, sink string) (CutResult, error) {
	if strings.TrimSpace(source) == "" || strings.TrimSpace(sink) == "" {
		return CutResult{}, errors.New("source and sink node IDs are required")
	}
	if source == sink {
		return CutResult{}, errors.New("source and sink must be distinct")
	}

	nodeSet := map[string]bool{source: true, sink: true}
	for _, e := range edges {
		if e.Capacity < 0 {
			return CutResult{}, fmt.Errorf("edge %q has negative capacity %d", e.ID, e.Capacity)
		}
		if e.From == "" || e.To == "" {
			return CutResult{}, fmt.Errorf("edge %q has empty endpoint", e.ID)
		}
		nodeSet[e.From] = true
		nodeSet[e.To] = true
	}

	nodes := sortedKeys(nodeSet)
	nodeIdx := make(map[string]int, len(nodes))
	for i, name := range nodes {
		nodeIdx[name] = i
	}
	sIdx := nodeIdx[source]
	tIdx := nodeIdx[sink]

	if len(edges) == 0 {
		return CutResult{
			MaxFlow:     0,
			ChokePoints: nil,
			SourceSide:  []string{source},
			SinkSide:    []string{sink},
		}, nil
	}

	// Copy and sort original edges deterministically so BFS exploration is 100% reproducible.
	sortedEdges := slices.Clone(edges)
	slices.SortFunc(sortedEdges, func(a, b Edge) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		if c := strings.Compare(a.To, b.To); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})

	n := len(nodes)
	adj := make([][]resEdge, n)
	for i, e := range sortedEdges {
		u := nodeIdx[e.From]
		v := nodeIdx[e.To]
		fwdIdx := len(adj[u])
		revIdx := len(adj[v])
		if u == v {
			// Self-loops cannot carry s-t flow.
			continue
		}
		adj[u] = append(adj[u], resEdge{to: v, rev: revIdx, cap: e.Capacity, origIdx: i})
		adj[v] = append(adj[v], resEdge{to: u, rev: fwdIdx, cap: 0, origIdx: -1})
	}

	// Edmonds-Karp: repeatedly augment along shortest BFS path in residual graph.
	maxFlow := 0
	parentNode := make([]int, n)
	parentEdge := make([]int, n)
	queue := make([]int, 0, n)

	for {
		for i := range parentNode {
			parentNode[i] = -1
			parentEdge[i] = -1
		}
		parentNode[sIdx] = sIdx
		queue = queue[:0]
		queue = append(queue, sIdx)

		for head := 0; head < len(queue) && parentNode[tIdx] == -1; head++ {
			u := queue[head]
			for ei, re := range adj[u] {
				if parentNode[re.to] == -1 && re.cap > 0 {
					parentNode[re.to] = u
					parentEdge[re.to] = ei
					queue = append(queue, re.to)
					if re.to == tIdx {
						break
					}
				}
			}
		}

		if parentNode[tIdx] == -1 {
			break
		}

		bottleneck := math.MaxInt
		for v := tIdx; v != sIdx; v = parentNode[v] {
			u := parentNode[v]
			ei := parentEdge[v]
			if adj[u][ei].cap < bottleneck {
				bottleneck = adj[u][ei].cap
			}
		}
		for v := tIdx; v != sIdx; v = parentNode[v] {
			u := parentNode[v]
			ei := parentEdge[v]
			rev := adj[u][ei].rev
			adj[u][ei].cap -= bottleneck
			adj[v][rev].cap += bottleneck
		}
		maxFlow += bottleneck
	}

	// Final BFS on residual graph from source to partition reachable (S) vs unreachable (T).
	reachable := make([]bool, n)
	reachable[sIdx] = true
	queue = queue[:0]
	queue = append(queue, sIdx)
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, re := range adj[u] {
			if !reachable[re.to] && re.cap > 0 {
				reachable[re.to] = true
				queue = append(queue, re.to)
			}
		}
	}

	var sourceSide, sinkSide []string
	for i, name := range nodes {
		if reachable[i] {
			sourceSide = append(sourceSide, name)
		} else {
			sinkSide = append(sinkSide, name)
		}
	}

	var chokes []ChokePoint
	for _, e := range sortedEdges {
		if e.Capacity <= 0 {
			continue
		}
		u := nodeIdx[e.From]
		v := nodeIdx[e.To]
		if reachable[u] && !reachable[v] {
			chokes = append(chokes, ChokePoint{
				EdgeID:      e.ID,
				From:        e.From,
				To:          e.To,
				FindingID:   e.FindingID,
				Layer:       e.Layer,
				Cost:        e.Capacity,
				ActionClass: e.ActionClass,
				RoutePath:   e.RoutePath,
				Description: e.Description,
			})
		}
	}

	slices.SortFunc(chokes, func(a, b ChokePoint) int {
		if a.Cost != b.Cost {
			return a.Cost - b.Cost
		}
		return strings.Compare(a.EdgeID, b.EdgeID)
	})

	return CutResult{
		MaxFlow:     maxFlow,
		ChokePoints: chokes,
		SourceSide:  sourceSide,
		SinkSide:    sinkSide,
	}, nil
}
