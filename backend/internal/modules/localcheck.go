package modules

import (
	"os"
)

func isLocalDataAvailable() bool {
	dataDir := os.Getenv("WOLFEE_DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}
	_, err := os.Stat(dataDir + "/osv")
	return err == nil
}
