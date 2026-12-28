package waf

import "testing"

func TestInstalledIgnoresLayerLine(t *testing.T) {
	st := Installed("    http-request set-var(txn.gui_layer) str(waflog) if { var(txn.waf.action) -m str deny } # haproxy-gui:layer\n")
	if st.Blocking {
		t.Fatal("a layer mark is not blocking")
	}
}
