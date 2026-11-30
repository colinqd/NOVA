module github.com/colinqd/NOVA/control-plane/nodeauthpostgres

go 1.23

require (
	github.com/colinqd/NOVA/control-plane/nodeauth v0.0.0
	github.com/colinqd/NOVA/control-plane/nodeca v0.0.0
)

replace github.com/colinqd/NOVA/control-plane/nodeauth => ../nodeauth
replace github.com/colinqd/NOVA/control-plane/nodeca => ../nodeca
