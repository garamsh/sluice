module github.com/garamsh/sluice/egressapi

go 1.26.0

require github.com/stretchr/testify v1.12.1

require go.yaml.in/yaml/v3 v3.0.6 // indirect

// A module that requires egressapi gets sealed at the version below, which is released with
// egressapi's own tag (docs/architecture/adr/0001); here it is the directory beside this one.
require github.com/garamsh/sluice/sealed v0.1.0-dev.17

replace github.com/garamsh/sluice/sealed => ../sealed
