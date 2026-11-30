module github.com/colinqd/NOVA/control-plane/nodeauth

go 1.23

require (
	github.com/colinqd/NOVA/control-plane/nodeca v0.0.0
	google.golang.org/grpc v1.72.2
)

replace github.com/colinqd/NOVA/control-plane/nodeca => ../nodeca
