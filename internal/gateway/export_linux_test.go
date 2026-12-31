package gateway

// FailRoutes has the kernel not say the host's routes.
func FailRoutes(err error) (back func()) {
	was := routeTable
	routeTable = func(int, int) ([]byte, error) { return nil, err }
	return func() { routeTable = was }
}
