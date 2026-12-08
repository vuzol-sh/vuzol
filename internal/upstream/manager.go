package upstream

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Manager owns and coordinates multiple isolated upstream MCP server processes.
type Manager struct {
	mu        sync.RWMutex
	processes map[string]*Process
	order     []string
}

// NewManager validates specs and constructs a Manager without starting processes.
func NewManager(specs []ServerSpec) (*Manager, error) {
	procs := make(map[string]*Process, len(specs))
	order := make([]string, 0, len(specs))

	for _, spec := range specs {
		if strings.TrimSpace(spec.Name) == "" {
			return nil, fmt.Errorf("upstream server name is required")
		}
		if strings.TrimSpace(spec.Command) == "" {
			return nil, fmt.Errorf("upstream %q: command is required", spec.Name)
		}
		if _, exists := procs[spec.Name]; exists {
			return nil, fmt.Errorf("duplicate upstream server %q", spec.Name)
		}
		procs[spec.Name] = NewProcess(spec)
		order = append(order, spec.Name)
	}

	sort.Strings(order)

	return &Manager{
		processes: procs,
		order:     order,
	}, nil
}

// Start launches all configured upstream processes. If any process fails to
// start, all previously started processes are gracefully closed before returning.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.RLock()
	order := make([]string, len(m.order))
	copy(order, m.order)
	m.mu.RUnlock()

	started := make([]*Process, 0, len(order))
	for _, name := range order {
		proc, _ := m.Get(name)
		if err := proc.Start(ctx); err != nil {
			for _, s := range started {
				_ = s.Close()
			}
			return err
		}
		started = append(started, proc)
	}

	return nil
}

// Get returns the Process registered under name.
func (m *Manager) Get(name string) (*Process, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.processes[name]
	return p, ok
}

// Names returns a sorted list of configured upstream server names.
func (m *Manager) Names() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.order))
	copy(out, m.order)
	return out
}

// Close gracefully stops all running upstream processes concurrently.
func (m *Manager) Close() error {
	m.mu.RLock()
	procs := make([]*Process, 0, len(m.processes))
	for _, name := range m.order {
		procs = append(procs, m.processes[name])
	}
	m.mu.RUnlock()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, proc := range procs {
		wg.Add(1)
		go func(p *Process) {
			defer wg.Done()
			if err := p.Close(); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("close upstream %q: %w", p.Name(), err))
				mu.Unlock()
			}
		}(proc)
	}

	wg.Wait()
	return errors.Join(errs...)
}
