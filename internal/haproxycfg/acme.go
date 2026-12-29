package haproxycfg

// Certificate authorities validate from anywhere, so ACME stays open. path_beg
// reads the raw path, so "/.well-known/acme-challenge/../../" would pass while
// the backend serves "/": a path with dot segments is never exempt.
var acmeLines = []string{
	"acl gui_acme_path path_beg /.well-known/acme-challenge/",
	"acl gui_acme_dots path,url_dec -m sub /..",
	"http-request set-var(txn.gui_acme) bool(true) if gui_acme_path !gui_acme_dots",
}

// notACME is the condition that goes with acmeLines.
const notACME = "!{ var(txn.gui_acme) -m bool }"
