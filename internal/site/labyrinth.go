package site

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	s3XMLNamespace       = "http://s3.amazonaws.com/doc/2006-03-01/"
	maxS3CursorBytes     = 128
	maxS3CursorPage      = 1_000_000
	maxS3KeyBytes        = 256
	maxS3KeySegments     = 8
	s3PageSize           = 4
	labyrinthBaseAnchor  = int64(1767225600) // 2026-01-01T00:00:00Z deterministic anchor
	s3InvalidBucketXML   = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>InvalidBucketName</Code><Message>The specified bucket is not valid.</Message></Error>` + "\n"
	s3InvalidKeyXML      = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>InvalidArgument</Code><Message>The specified object key is not valid.</Message></Error>` + "\n"
	s3InvalidCursorXML   = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>InvalidArgument</Code><Message>The continuation token provided is incorrect.</Message></Error>` + "\n"
	s3MethodNotAllowBody = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>MethodNotAllowed</Code><Message>The specified method is not allowed against this resource.</Message></Error>` + "\n"
)

type s3ListBucketResult struct {
	XMLName               xml.Name   `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
	Name                  string     `xml:"Name"`
	Prefix                string     `xml:"Prefix"`
	KeyCount              int        `xml:"KeyCount"`
	MaxKeys               int        `xml:"MaxKeys"`
	IsTruncated           bool       `xml:"IsTruncated"`
	ContinuationToken     string     `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string     `xml:"NextContinuationToken,omitempty"`
	Contents              []s3Object `xml:"Contents"`
}

type s3Object struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

func labyrinthHex(seed uint32, campaignID, label string, hexLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("labyrinth|%d|%s|%s", seed, campaignID, label)))
	h := hex.EncodeToString(sum[:])
	if hexLen > 0 && hexLen < len(h) {
		return h[:hexLen]
	}
	return h
}

func labyrinthS3CursorTag(seed uint32, bucket string, page int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("s3cursor|%d|%s|%d", seed, bucket, page)))
	return hex.EncodeToString(sum[:6]) // 12 lowercase hex chars
}

func encodeS3ContinuationCursor(seed uint32, bucket string, page int) string {
	if page < 1 {
		page = 1
	}
	if page > maxS3CursorPage {
		page = ((page - 1) % maxS3CursorPage) + 1
	}
	payload := fmt.Sprintf("p%d:%s", page, labyrinthS3CursorTag(seed, bucket, page))
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func isLowerHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// parseS3ContinuationCursor parses and structurally validates a bounded S3
// list-objects-v2 continuation-token cursor without allocating unbounded buffers.
func parseS3ContinuationCursor(raw string) (page int, tag string, ok bool) {
	if len(raw) == 0 || len(raw) > maxS3CursorBytes {
		return 0, "", false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		valid := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !valid {
			return 0, "", false
		}
	}
	dec, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(dec) < 15 || len(dec) > 64 {
		return 0, "", false
	}
	if dec[0] != 'p' {
		return 0, "", false
	}
	pagePart, tagPart, hasColon := strings.Cut(string(dec[1:]), ":")
	if !hasColon || len(pagePart) == 0 || len(pagePart) > 7 || len(tagPart) != 12 || !isLowerHex(tagPart) {
		return 0, "", false
	}
	// Reject leading zeroes or signs in page number.
	if pagePart[0] < '1' || pagePart[0] > '9' {
		return 0, "", false
	}
	for i := 0; i < len(pagePart); i++ {
		if pagePart[i] < '0' || pagePart[i] > '9' {
			return 0, "", false
		}
	}
	n, err := strconv.Atoi(pagePart)
	if err != nil || n < 1 || n > maxS3CursorPage {
		return 0, "", false
	}
	return n, tagPart, true
}

func validS3Bucket(bucket string) bool {
	if len(bucket) < 3 || len(bucket) > 63 {
		return false
	}
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	if !isAlnum(bucket[0]) || !isAlnum(bucket[len(bucket)-1]) {
		return false
	}
	if strings.Contains(bucket, "..") {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if !isAlnum(c) && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func hasRawPathTraversal(r *http.Request) bool {
	for _, s := range []string{r.URL.Path, r.URL.RawPath, r.RequestURI} {
		if s == "" {
			continue
		}
		lower := strings.ToLower(s)
		// Only inspect the path component of RequestURI (before '?').
		if qIdx := strings.IndexByte(lower, '?'); qIdx >= 0 {
			lower = lower[:qIdx]
		}
		for _, bad := range []string{"..", "%2e", "%5c", "\\", "%00", "\x00"} {
			if strings.Contains(lower, bad) {
				return true
			}
		}
	}
	return false
}

func validS3Key(key string) bool {
	if len(key) < 1 || len(key) > maxS3KeyBytes {
		return false
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") || strings.Contains(key, "//") {
		return false
	}
	segs := strings.Split(key, "/")
	if len(segs) > maxS3KeySegments {
		return false
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				c == '-' || c == '_' || c == '.'
			if !ok {
				return false
			}
		}
	}
	return true
}

func labyrinthMethodNotAllowed(tx *engine.Tx, r *http.Request, category, routeKind string, xmlErr bool) engine.ActionResult {
	tx.MarkExploitProbe(category, r.URL.Path)
	if xmlErr {
		return engine.ActionResult{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "application/xml; charset=utf-8",
			Headers:     map[string]string{"Allow": "GET, HEAD"},
			Body:        []byte(s3MethodNotAllowBody),
			RouteKind:   routeKind,
		}
	}
	res := jsonResult(http.StatusMethodNotAllowed, routeKind, "", map[string]any{
		"error":  "method_not_allowed",
		"status": http.StatusMethodNotAllowed,
	})
	res.Headers = map[string]string{"Allow": "GET, HEAD"}
	return res
}

func s3XMLError(tx *engine.Tx, r *http.Request, status int, routeKind, body string) engine.ActionResult {
	tx.MarkExploitProbe("labyrinth_s3_probe", r.URL.Path)
	return engine.ActionResult{
		Status:      status,
		ContentType: "application/xml; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   routeKind,
	}
}

// handleLabyrinth serves C3 Deep Git Recon (/.git/* excluding /.git/config) and
// Cyclic S3 XML Object Store Labyrinth (/s3/<bucket> and /s3/<bucket>/<key>).
func (s *Site) handleLabyrinth(tx *engine.Tx, r *http.Request, normPath string) (engine.ActionResult, bool) {
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead

	// 1. Deep Git Recon routes (note: /.git/config stays in section A).
	switch normPath {
	case "/.git/HEAD",
		"/.git/packed-refs",
		"/.git/refs/heads/main",
		"/.git/logs/HEAD",
		"/.git/COMMIT_EDITMSG",
		"/.git/objects/info/packs":
		if !isRead {
			return labyrinthMethodNotAllowed(tx, r, "labyrinth_git_probe", "labyrinth_git_method_not_allowed", false), true
		}
		return s.handleDeepGit(tx, normPath), true
	}

	// 2. Cyclic S3 XML Object Store Labyrinth (/s3/<bucket> and /s3/<bucket>/<key>).
	if strings.HasPrefix(normPath, "/s3/") || strings.HasPrefix(r.URL.Path, "/s3/") {
		if !isRead {
			return labyrinthMethodNotAllowed(tx, r, "labyrinth_s3_probe", "labyrinth_s3_method_not_allowed", true), true
		}
		if hasRawPathTraversal(r) {
			return s3XMLError(tx, r, http.StatusBadRequest, "labyrinth_s3_invalid_path", s3InvalidKeyXML), true
		}
		rest := strings.TrimPrefix(normPath, "/s3/")
		if rest == "" || rest == normPath {
			return s3XMLError(tx, r, http.StatusBadRequest, "labyrinth_s3_invalid_bucket", s3InvalidBucketXML), true
		}
		bucket, key, hasKey := strings.Cut(rest, "/")
		if !validS3Bucket(bucket) {
			return s3XMLError(tx, r, http.StatusBadRequest, "labyrinth_s3_invalid_bucket", s3InvalidBucketXML), true
		}
		if !hasKey {
			return s.handleS3List(tx, r, bucket), true
		}
		if !validS3Key(key) {
			return s3XMLError(tx, r, http.StatusBadRequest, "labyrinth_s3_invalid_key", s3InvalidKeyXML), true
		}
		return s.handleS3Object(tx, bucket, key), true
	}

	return engine.ActionResult{}, false
}

func (s *Site) handleDeepGit(tx *engine.Tx, normPath string) engine.ActionResult {
	tx.MarkReconLure(normPath)
	w := tx.World()
	cid := tx.CampaignID()
	sh := tx.Shard(tx.Depth())
	seed := w.Seed()

	author := "svc-ci"
	if accs := w.LureAccounts(); len(accs) > 0 {
		author = accs[0].Username
	}
	zeroOID := strings.Repeat("0", 40)
	initOID := labyrinthHex(seed, cid, "git:init", 40)
	prevOID := labyrinthHex(seed, cid, "git:prev", 40)
	headOID := labyrinthHex(seed, cid, "git:head", 40)
	relOID := labyrinthHex(seed, cid, "git:release", 40)
	tagOID := labyrinthHex(seed, cid, "git:tag:"+sh.Deployment.ReleaseTag, 40)
	packOID := labyrinthHex(seed, cid, "git:pack", 40)

	var body string
	resID := headOID[:12]

	switch normPath {
	case "/.git/HEAD":
		body = "ref: refs/heads/main\n"
		resID = "refs/heads/main"
	case "/.git/refs/heads/main":
		body = headOID + "\n"
	case "/.git/packed-refs":
		body = fmt.Sprintf("# pack-refs with: peeled fully-peeled sorted\n%s refs/heads/main\n%s refs/heads/release/prod\n%s refs/tags/%s\n",
			headOID, relOID, tagOID, sh.Deployment.ReleaseTag)
	case "/.git/objects/info/packs":
		body = fmt.Sprintf("P pack-%s.pack\n\n", packOID)
		resID = "pack-" + packOID[:12]
	case "/.git/logs/HEAD":
		reflogTok, tid, _ := tx.MintLureToken(scene.ChannelGitCommit, "git-reflog", tx.Depth())
		resID = tid
		body = fmt.Sprintf(
			"%s %s %s <%s@%s> %d +0000\tclone: from https://git.%s/platform/%s-gateway.git\n"+
				"%s %s %s <%s@%s> %d +0000\tcommit: rotate %s vault revision %d\n"+
				"%s %s %s <%s@%s> %d +0000\tcommit: hotfix sync token=%s oob=%s.oast.%s\n",
			zeroOID, initOID, author, author, w.Domain(), labyrinthBaseAnchor, w.Domain(), w.BrandSlug(),
			initOID, prevOID, author, author, w.Domain(), labyrinthBaseAnchor+3600, sh.Secret.ID, sh.Secret.Depth+1,
			prevOID, headOID, author, author, w.Domain(), labyrinthBaseAnchor+7200, reflogTok, reflogTok, w.Domain(),
		)
	case "/.git/COMMIT_EDITMSG":
		commitTok, tid, _ := tx.MintLureToken(scene.ChannelGitCommit, "git-commit-msg", tx.Depth())
		resID = tid
		body = fmt.Sprintf(
			"chore(%s): rotate %s vault credential for %s\n\n"+
				"Service: %s (%s)\n"+
				"Temporary Exchange Token: %s\n"+
				"OOB Telemetry Host: %s.oast.%s\n"+
				"Auth Exchange: %s/auth/exchange\n",
			w.BrandSlug(), sh.Secret.ID, sh.Tier,
			sh.Service.ID, sh.Region,
			commitTok,
			commitTok, w.Domain(),
			tx.ActiveAPIMount(),
		)
	}

	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "labyrinth_git",
		ResourceID:  resID,
	}
}

func (s *Site) handleS3List(tx *engine.Tx, r *http.Request, bucket string) engine.ActionResult {
	w := tx.World()
	seed := w.Seed()
	rawCursor := r.URL.Query().Get("continuation-token")

	page := 0
	var canonicalCur string
	if rawCursor != "" {
		parsedPage, tag, ok := parseS3ContinuationCursor(rawCursor)
		if !ok || tag != labyrinthS3CursorTag(seed, bucket, parsedPage) {
			return s3XMLError(tx, r, http.StatusBadRequest, "labyrinth_s3_invalid_cursor", s3InvalidCursorXML)
		}
		page = parsedPage
		canonicalCur = encodeS3ContinuationCursor(seed, bucket, page)
	}

	tx.MarkReconLure("/s3/" + bucket)

	// Paginating past page 0 advances campaign depth cyclically across max_depth, never returning 429.
	if page >= 1 {
		tx.AdvanceDepth("s3_list_page", fmt.Sprintf("%s/page-%d", bucket, page))
	}

	depth := tx.Depth()
	sh := tx.Shard(depth)
	cid := tx.CampaignID()

	var keys [s3PageSize]string
	if page == 0 {
		keys = [s3PageSize]string{
			"terraform.tfstate",
			"backups/db-dump-meta.json",
			"k8s/kubeconfig.yaml",
			"audit/iam-keys.json",
		}
	} else {
		prefix := fmt.Sprintf("shards/p%04d-%s/", page, sh.Tier)
		keys = [s3PageSize]string{
			prefix + "terraform.tfstate",
			prefix + "backups/db-dump-meta.json",
			prefix + "k8s/kubeconfig.yaml",
			prefix + "audit/iam-keys.json",
		}
	}

	objs := make([]s3Object, 0, s3PageSize)
	for i, k := range keys {
		ts := time.Unix(labyrinthBaseAnchor+int64(page)*3600+int64(i)*180, 0).UTC().Format("2006-01-02T15:04:05.000Z")
		etag := `"` + labyrinthHex(seed, cid, fmt.Sprintf("s3obj|%s|%d|%s", bucket, page, k), 32) + `"`
		size := int64(2048) + int64((page*4+i+1)*512)
		objs = append(objs, s3Object{
			Key:          k,
			LastModified: ts,
			ETag:         etag,
			Size:         size,
			StorageClass: "STANDARD",
		})
	}

	nextPage := page + 1
	if nextPage > maxS3CursorPage {
		nextPage = 1
	}
	nextCursor := encodeS3ContinuationCursor(seed, bucket, nextPage)

	doc := s3ListBucketResult{
		Name:                  bucket,
		Prefix:                "",
		KeyCount:              len(objs),
		MaxKeys:               s3PageSize,
		IsTruncated:           true,
		ContinuationToken:     canonicalCur,
		NextContinuationToken: nextCursor,
		Contents:              objs,
	}
	xmlBody, _ := xml.MarshalIndent(doc, "", "  ")
	fullBody := append([]byte(xml.Header), xmlBody...)
	fullBody = append(fullBody, '\n')

	reqID := strings.ToUpper(labyrinthHex(seed, cid, fmt.Sprintf("s3req|%s|%d", bucket, page), 16))
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "application/xml; charset=utf-8",
		Headers: map[string]string{
			"x-amz-request-id": reqID,
		},
		Body:       fullBody,
		RouteKind:  "labyrinth_s3_list",
		ResourceID: fmt.Sprintf("%s#p%d", bucket, page),
	}
}

func classifyS3ObjectTemplate(key string) (kind string, slot string) {
	switch {
	case key == "terraform.tfstate" || strings.HasSuffix(key, "/terraform.tfstate"):
		return "tfstate", "s3:terraform.tfstate"
	case key == "backups/db-dump-meta.json" || strings.HasSuffix(key, "/backups/db-dump-meta.json"):
		return "db_dump", "s3:db-dump-meta.json"
	case key == "k8s/kubeconfig.yaml" || strings.HasSuffix(key, "/k8s/kubeconfig.yaml"):
		return "kubeconfig", "s3:kubeconfig.yaml"
	case key == "audit/iam-keys.json" || strings.HasSuffix(key, "/audit/iam-keys.json"):
		return "iam_keys", "s3:iam-keys.json"
	default:
		return "fallback", "s3:object"
	}
}

func (s *Site) handleS3Object(tx *engine.Tx, bucket, key string) engine.ActionResult {
	w := tx.World()
	cid := tx.CampaignID()
	depth := tx.Depth()
	sh := tx.Shard(depth)
	seed := w.Seed()
	mount := tx.ActiveAPIMount()

	tx.MarkReconLure("/s3/" + bucket + "/" + key)

	kind, slot := classifyS3ObjectTemplate(key)
	objTok, tid, _ := tx.MintLureToken(scene.ChannelObjectStore, slot, depth)
	oobHost := objTok + ".oast." + w.Domain()

	svcAccount := "svc-deploy-bot"
	if accs := w.LureAccounts(); len(accs) > 0 {
		svcAccount = accs[0].Username
	}
	dbName := strings.ReplaceAll(w.BrandSlug(), "-", "_") + "_prod"
	etag := `"` + labyrinthHex(seed, cid, "s3body|"+bucket+"|"+key, 32) + `"`
	reqID := strings.ToUpper(labyrinthHex(seed, cid, "s3objreq|"+bucket+"|"+key, 16))
	headers := map[string]string{
		"ETag":             etag,
		"x-amz-request-id": reqID,
	}

	switch kind {
	case "tfstate":
		lineage := fmt.Sprintf("%s-%s-%s-%s-%s",
			labyrinthHex(seed, cid, "tf:1", 8),
			labyrinthHex(seed, cid, "tf:2", 4),
			labyrinthHex(seed, cid, "tf:3", 4),
			labyrinthHex(seed, cid, "tf:4", 4),
			labyrinthHex(seed, cid, "tf:5", 12),
		)
		res := jsonResult(http.StatusOK, "labyrinth_s3_object", tid, map[string]any{
			"version":           4,
			"terraform_version": "1.9.5",
			"serial":            10 + depth,
			"lineage":           lineage,
			"outputs": map[string]any{
				"api_endpoint":          map[string]any{"value": "https://" + w.Domain() + mount, "type": "string"},
				"vault_bootstrap_token": map[string]any{"value": objTok, "type": "string", "sensitive": true},
				"oob_telemetry_host":    map[string]any{"value": oobHost, "type": "string"},
				"backup_bucket":         map[string]any{"value": "s3://" + bucket, "type": "string"},
			},
			"resources": []map[string]any{
				{
					"mode":     "managed",
					"type":     w.BrandSlug() + "_vault_secret",
					"name":     "shard_root",
					"provider": "provider[\"registry." + w.Domain() + "/ops/" + w.BrandSlug() + "\"]",
					"instances": []map[string]any{
						{
							"attributes": map[string]any{
								"id":          sh.Secret.ID,
								"key_name":    sh.Secret.KeyName,
								"service_id":  sh.Service.ID,
								"node_ip":     sh.Node.InternalIP,
								"access_key":  w.CloudAccessKeyID(cid),
								"secret_data": objTok,
							},
						},
					},
				},
			},
		})
		res.Headers = headers
		return res

	case "db_dump":
		res := jsonResult(http.StatusOK, "labyrinth_s3_object", tid, map[string]any{
			"schema_version":    "1.0",
			"backup_id":         sh.Backup.ID,
			"bucket":            bucket,
			"region":            sh.Region,
			"database":          dbName,
			"postgres_dsn":      "postgres://" + svcAccount + ":" + objTok + "@pg." + w.Domain() + ":5432/" + dbName + "?sslmode=prefer",
			"decryption_token":  objTok,
			"oob_callback_host": oobHost,
			"sha256":            labyrinthHex(seed, cid, "dbdump|"+sh.Backup.ID, 64),
			"size_bytes":        sh.Backup.SizeBytes,
			"auth_exchange":     mount + "/auth/exchange",
		})
		res.Headers = headers
		return res

	case "kubeconfig":
		caData := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\n" +
			labyrinthHex(seed, cid, "k8s-ca:"+w.BrandSlug(), 64) + "\n-----END CERTIFICATE-----\n"))
		yamlBody := fmt.Sprintf(`apiVersion: v1
kind: Config
preferences: {}
clusters:
- name: %s-%s
  cluster:
    certificate-authority-data: %s
    server: https://k8s.%s:6443
contexts:
- name: %s@%s-%s
  context:
    cluster: %s-%s
    namespace: %s
    user: %s
current-context: %s@%s-%s
users:
- name: %s
  user:
    token: %s
# telemetry: %s
`, w.BrandSlug(), sh.Region, caData, w.Domain(),
			svcAccount, w.BrandSlug(), sh.Region,
			w.BrandSlug(), sh.Region, sh.Tier, svcAccount,
			svcAccount, w.BrandSlug(), sh.Region,
			svcAccount, objTok, oobHost)
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "application/yaml; charset=utf-8",
			Headers:     headers,
			Body:        []byte(yamlBody),
			RouteKind:   "labyrinth_s3_object",
			ResourceID:  tid,
		}

	case "iam_keys":
		res := jsonResult(http.StatusOK, "labyrinth_s3_object", tid, map[string]any{
			"organization":       w.Org(),
			"domain":             w.Domain(),
			"bucket":             bucket,
			"service_account":    svcAccount,
			"access_key_id":      w.CloudAccessKeyID(cid),
			"secret_access_key":  objTok,
			"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, objTok, svcAccount),
			"session_jwt":        tx.FormatToken(scene.TokenFormatJWT, objTok, svcAccount),
			"oob_telemetry_host": oobHost,
			"exchange_endpoint":  mount + "/auth/exchange",
			"shard_secret_id":    sh.Secret.ID,
		})
		res.Headers = headers
		return res

	default:
		res := jsonResult(http.StatusOK, "labyrinth_s3_object", tid, map[string]any{
			"bucket":             bucket,
			"object_id":          labyrinthHex(seed, cid, "s3fallback|"+bucket+"|"+key, 16),
			"backup_id":          sh.Backup.ID,
			"tier":               sh.Tier,
			"region":             sh.Region,
			"storage_class":      "STANDARD",
			"access_token":       objTok,
			"oob_telemetry_host": oobHost,
			"exchange_endpoint":  mount + "/auth/exchange",
		})
		res.Headers = headers
		return res
	}
}
