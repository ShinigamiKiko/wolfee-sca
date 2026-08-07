package worker

import (
	"context"
	"fmt"
	"log"
	"time"

	"sca-go/internal/service"
)

const (
	pollInterval     = 250 * time.Millisecond
	errorBackoff     = 5 * time.Second
	scheduleInterval = time.Minute
)

type Worker struct {
	svc    *service.Service
	logger *log.Logger
}

// RunScheduler periodically refreshes vulnerability results for configured
// projects without competing with the normal job workers.
func (w *Worker) RunScheduler(ctx context.Context) {
	w.runScheduledRescans(ctx)
	ticker := time.NewTicker(scheduleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.runScheduledRescans(ctx)
		}
	}
}

func (w *Worker) runScheduledRescans(ctx context.Context) {
	queued, err := w.svc.ScheduleDueRescans(ctx, time.Now().UTC())
	if err != nil {
		w.logger.Printf("[scheduler] error: %v", err)
		return
	}
	if queued > 0 {
		w.logger.Printf("[scheduler] queued %d default-branch rescan(s)", queued)
	}
}

func New(svc *service.Service, logger *log.Logger) *Worker {
	return &Worker{svc: svc, logger: logger}
}

func (w *Worker) Run(ctx context.Context) {
	w.logger.Println("[worker] started")
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.logger.Println("[worker] shutting down")
			return
		case <-ticker.C:
			w.drainQueue(ctx)
		}
	}
}

func (w *Worker) drainQueue(ctx context.Context) {
	for {
		processed, err := w.svc.ProcessNextJob(ctx)
		if err != nil {
			w.logger.Printf("[worker] job error: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(errorBackoff):
			}
			return
		}
		if !processed {
			return
		}
		w.logger.Println("[worker] job completed")
	}
}

func (w *Worker) RunOnce(ctx context.Context) error {
	processed, err := w.svc.ProcessNextJob(ctx)
	if err != nil {
		return fmt.Errorf("worker: %w", err)
	}
	if !processed {
		w.logger.Println("[worker] no pending jobs")
	}
	return nil
}
