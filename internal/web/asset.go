package web

// assetVersion busts browser caches of the stylesheet after an upgrade.
var assetVersion = "dev"

// SetAssetVersion is called once at start-up, before any page renders.
func SetAssetVersion(v string) { assetVersion = v }

func assetURL(name string) string { return "/static/" + name + "?v=" + assetVersion }
