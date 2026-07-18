package httphandler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"sca-go/internal/auth"

	"sca-go/internal/domain"
	"sca-go/internal/service"
)

func (h *Handler) handleBOMUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeError(w, r, 405, "POST or PUT required")
		return
	}

	const maxBOMBytes = 20 << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxBOMBytes)

	projectID, branchID, raw, err := h.parseBOMUploadRequest(w, r, maxBOMBytes)
	if err != nil {
		return
	}

	result, err := h.svc.UploadBOMToBranch(r.Context(), projectID, branchID, raw)
	if err != nil {
		log.Printf("[api][bom] upload failed project=%s err=%v", projectID, err)
		writeServiceError(w, r, err)
		return
	}
	log.Printf("[api][bom] upload queued project=%s branch=%s bom=%s job=%s bytes=%d", projectID, result.BranchUUID, result.BOMUUID, result.JobUUID, len(raw))
	fmt.Printf("[api][bom] created job=%s project=%s token=%s\n", result.JobUUID, projectID, result.JobUUID)

	writeJSON(w, 200, dtBomResponse{Token: result.JobUUID, BranchUUID: result.BranchUUID})
}

type dtBOMUploadJSON struct {
	ProjectUUID    string   `json:"projectUUID"`
	Project        string   `json:"project"`
	ProjectName    string   `json:"projectName"`
	ProjectVersion string   `json:"projectVersion"`
	ProjectTags    []string `json:"projectTags"`
	Classifier     string   `json:"classifier"`
	ParentUUID     string   `json:"parentUUID"`
	IsLatest       *bool    `json:"isLatest"`
	AutoCreate     bool     `json:"autoCreate"`
	Upload         bool     `json:"upload"`
	Branch         string   `json:"branch"`
	BOM            string   `json:"bom"`
}

func (h *Handler) parseBOMUploadRequest(w http.ResponseWriter, r *http.Request, maxBOMBytes int64) (string, string, []byte, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") {
		var req dtBOMUploadJSON
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, r, 400, "invalid JSON body")
			return "", "", nil, err
		}
		projectID := strings.TrimSpace(req.ProjectUUID)
		if projectID == "" {
			projectID = strings.TrimSpace(req.Project)
		}
		if projectID == "" {
			projectID = strings.TrimSpace(req.ProjectName)
		}
		if projectID == "" {
			writeError(w, r, 400, `"project" or "projectName" field is required`)
			return "", "", nil, errors.New("missing project")
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.BOM))
		if err != nil {
			writeError(w, r, 400, `"bom" must be base64-encoded CycloneDX JSON`)
			return "", "", nil, err
		}
		if int64(len(raw)) > maxBOMBytes {
			writeError(w, r, 413, "BOM file too large — maximum 20 MB")
			return "", "", nil, errors.New("bom too large")
		}
		autoCreate := req.AutoCreate || req.Upload
		projectUUID, err := h.resolveBOMProjectID(r, projectID, req.ProjectVersion, autoCreate, &req)
		if err != nil {
			writeServiceError(w, r, err)
			return "", "", nil, err
		}
		branch, err := h.resolveBOMBranch(r, projectUUID, req.Branch, autoCreate)
		if err != nil {
			writeServiceError(w, r, err)
			return "", "", nil, err
		}
		return projectUUID, branch.UUID, raw, nil
	}

	if err := r.ParseMultipartForm(maxBOMBytes); err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeError(w, r, 413, "BOM file too large — maximum 20 MB")
			return "", "", nil, err
		}
		writeError(w, r, 400, "expected multipart/form-data with 'project' and 'bom' fields")
		return "", "", nil, err
	}
	projectID := strings.TrimSpace(r.FormValue("project"))
	autoCreate := r.FormValue("autoCreate") == "true" || r.FormValue("upload") == "true"
	branchRef := strings.TrimSpace(r.FormValue("branch"))

	file, _, err := r.FormFile("bom")
	if err != nil {
		writeError(w, r, 400, `"bom" file field is required`)
		return "", "", nil, err
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, maxBOMBytes+1))
	if err != nil {
		writeError(w, r, 400, "failed to read BOM file")
		return "", "", nil, err
	}
	if int64(len(raw)) > maxBOMBytes {
		writeError(w, r, 413, "BOM file too large — maximum 20 MB")
		return "", "", nil, errors.New("bom too large")
	}

	projectUUID, err := h.resolveBOMProjectID(r, projectID, "", autoCreate, nil)
	if err != nil {
		writeServiceError(w, r, err)
		return "", "", nil, err
	}
	branch, err := h.resolveBOMBranch(r, projectUUID, branchRef, autoCreate)
	if err != nil {
		writeServiceError(w, r, err)
		return "", "", nil, err
	}
	return projectUUID, branch.UUID, raw, nil
}

func (h *Handler) resolveBOMBranch(r *http.Request, projectUUID, branchRef string, autoCreate bool) (domain.ProjectBranch, error) {
	branchRef = strings.TrimSpace(branchRef)
	if autoCreate && branchRef != "" {
		branch, _, err := h.svc.GetOrCreateBranch(r.Context(), projectUUID, branchRef)
		return branch, err
	}
	return h.svc.ResolveBranch(r.Context(), projectUUID, branchRef)
}

func (h *Handler) resolveBOMProjectID(r *http.Request, projectID, projectVersion string, autoCreate bool, payload *dtBOMUploadJSON) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", service.ErrBadRequest(`"project" field is required`)
	}

	if autoCreate && !looksLikeUUID(projectID) {
		if payload != nil {
			created, err := h.svc.CreateProject(r.Context(), domain.Project{
				Name:       projectID,
				Version:    projectVersion,
				Classifier: payload.Classifier,
				Tags:       payload.ProjectTags,
				ParentUUID: payload.ParentUUID,
			})
			if err == nil {
				return created.UUID, nil
			}
			log.Printf("[api][bom] auto-create project %q failed: %v", projectID, err)
		}
		p, _, err := h.svc.GetOrCreateBySlug(r.Context(), projectID, projectVersion)
		if err == nil {
			return p.UUID, nil
		}
		log.Printf("[api][bom] get-or-create project %q by slug failed: %v", projectID, err)
	}

	if looksLikeUUID(projectID) {
		if _, err := h.svc.GetProject(r.Context(), projectID); err != nil {
			return "", service.ErrNotFound("project not found")
		}
		return projectID, nil
	}
	p, err := h.svc.GetProject(r.Context(), projectID)
	if err != nil {
		return "", err
	}
	return p.UUID, nil
}

func (h *Handler) handleBOMToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	jobUUID := strings.TrimPrefix(r.URL.Path, "/api/v1/bom/token/")
	if jobUUID == "" {
		writeError(w, r, 400, "token required")
		return
	}
	job, err := h.svc.GetJobStatus(r.Context(), jobUUID)
	if err != nil {
		log.Printf("[api][bom] token lookup failed token=%s err=%v", jobUUID, err)
		writeServiceError(w, r, err)
		return
	}
	processing := job.Status == domain.JobPending || job.Status == domain.JobProcessing
	fmt.Printf("[api][bom] token lookup token=%s processing=%v job=%s status=%s\n", jobUUID, processing, job.UUID, job.Status)
	if processing {
		ageSec := int(time.Since(job.CreatedAt).Seconds())
		log.Printf("[api][bom] token=%s status=%s processing=true ageSec=%d createdAt=%s updatedAt=%s",
			jobUUID, job.Status, ageSec,
			job.CreatedAt.UTC().Format(time.RFC3339),
			job.UpdatedAt.UTC().Format(time.RFC3339))
		writeJSON(w, 200, dtBomStatus{Processing: true})
		return
	}
	status := dtBomStatus{Processing: false, Gate: "pass", Pipeline: "passed", BOMUUID: job.BOMUUID}
	if job.Status == domain.JobFailed {
		status.Gate = ""
		status.Pipeline = "failed"
		status.Error = job.Error
		log.Printf("[api][bom] token=%s status=FAILED bom=%s err=%s", jobUUID, job.BOMUUID, job.Error)
	} else {
		findings, err := h.svc.GetFindingsByBOM(r.Context(), job.BOMUUID)
		if err != nil {
			log.Printf("[api][bom] token=%s bom=%s findings fetch failed: %v", jobUUID, job.BOMUUID, err)
			status.Gate = ""
			status.Pipeline = "failed"
			status.Error = "failed to fetch findings"
		} else {
			for _, f := range findings {
				if f.Gate == "block" {
					status.Gate = "block"
					status.Pipeline = "failed"
					break
				}
			}
			log.Printf("[api][bom] token=%s status=%s bom=%s findings=%d gate=%s pipeline=%s", jobUUID, job.Status, job.BOMUUID, len(findings), status.Gate, status.Pipeline)
		}
	}
	writeJSON(w, 200, status)
}

func (h *Handler) handleBOMByProject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/bom/project/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)
	bom, err := h.svc.GetLatestBOMForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Query().Get("download") == "1" {
		ext := "json"
		if strings.Contains(strings.ToLower(bom.Format), "xml") {
			ext = "xml"
		}
		filename := sanitizeFilename(fmt.Sprintf("sbom-%s.%s", projectID, ext))
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	}
	w.WriteHeader(200)
	w.Write(bom.Raw)
}

func (h *Handler) handleBOMByID(w http.ResponseWriter, r *http.Request) {
	bomID := strings.TrimPrefix(r.URL.Path, "/api/v1/bom/id/")
	bomID = strings.TrimSuffix(bomID, "/")
	if bomID == "" {
		writeError(w, r, 400, "bom uuid required")
		return
	}

	if r.Method == http.MethodDelete {
		if !h.require(w, r, auth.PortfolioManagement) {
			return
		}
		if err := h.svc.DeleteBOM(r.Context(), bomID); err != nil {
			log.Printf("[api][bom] delete failed bom=%s err=%v", bomID, err)
			writeServiceError(w, r, err)
			return
		}
		log.Printf("[api][bom] deleted bom=%s", bomID)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET or DELETE required")
		return
	}
	bom, err := h.svc.GetBOMByID(r.Context(), bomID)
	if err != nil {
		log.Printf("[api][bom] by_id failed bom=%s err=%v", bomID, err)
		writeServiceError(w, r, err)
		return
	}
	log.Printf("[api][bom] by_id hit bom=%s project=%s status=%s bytes=%d", bom.UUID, bom.ProjectUUID, bom.Status, len(bom.Raw))
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Query().Get("download") == "1" {
		ext := "json"
		if strings.Contains(strings.ToLower(bom.Format), "xml") {
			ext = "xml"
		}
		filename := sanitizeFilename(fmt.Sprintf("sbom-%s.%s", bom.UUID, ext))
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	}
	w.WriteHeader(200)
	w.Write(bom.Raw)
}

func (h *Handler) handleBOMRescan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, 405, "POST required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/bom/rescan/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)
	result, err := h.svc.RescanActiveBOMForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		log.Printf("[api][bom] rescan failed project=%s err=%v", projectID, err)
		writeServiceError(w, r, err)
		return
	}
	log.Printf("[api][bom] rescan queued project=%s bom=%s job=%s", projectID, result.BOMUUID, result.JobUUID)
	writeJSON(w, 200, dtBomResponse{Token: result.JobUUID, BranchUUID: result.BranchUUID})
}

func (h *Handler) handleImportSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, 405, "GET required")
		return
	}
	projectID := strings.TrimPrefix(r.URL.Path, "/api/v1/bom/summary/")
	if projectID == "" {
		writeError(w, r, 400, "project uuid required")
		return
	}
	projectID = resolveProjectID(h, r, projectID)
	summary, err := h.svc.GetImportSummaryForBranch(r.Context(), projectID, requestedBranch(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	if summary == nil {
		writeJSON(w, 200, map[string]any{"available": false})
		return
	}
	writeJSON(w, 200, summary)
}
