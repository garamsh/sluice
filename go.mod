module github.com/garamsh/sluice

go 1.26.0

// egressapi and sealed are modules of their own, which other repositories require by their tags
// (docs/adr/0001). Here they are the directories beside this file; the versions below are the
// ones released with this module's tag.
replace (
	github.com/garamsh/sluice/egressapi => ./egressapi
	github.com/garamsh/sluice/sealed => ./sealed
)

require (
	github.com/garamsh/sluice/egressapi v0.1.0-dev.1
	github.com/garamsh/sluice/sealed v0.1.0-dev.1
	github.com/stretchr/testify v1.12.1
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
