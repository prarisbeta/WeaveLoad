package web

import "haproxy-gui/internal/store"

// nodeTileValues are the headline figures above the Nodes table.
type nodeTileValues struct {
	Total    int
	Healthy  int // every use of the node is up
	Degraded int // some, but not all, uses are up
	Down     int // no use is up
}

// nodeTiles buckets nodes by how many of their pool uses are up.
func nodeTiles(nodes []nodeView) nodeTileValues {
	v := nodeTileValues{Total: len(nodes)}
	for _, n := range nodes {
		switch {
		case n.Total > 0 && n.Up == n.Total:
			v.Healthy++
		case n.Up == 0:
			v.Down++
		default:
			v.Degraded++
		}
	}
	return v
}

// auditTileValues summarise the audit entries on the page.
type auditTileValues struct {
	Entries int
	Actors  int
	Actions int
}

// auditTiles counts entries and the distinct users and actions among them.
func auditTiles(entries []store.AuditEntry) auditTileValues {
	actors := map[string]struct{}{}
	actions := map[string]struct{}{}
	for _, e := range entries {
		actors[e.UserEmail] = struct{}{}
		actions[e.Action] = struct{}{}
	}
	return auditTileValues{Entries: len(entries), Actors: len(actors), Actions: len(actions)}
}
