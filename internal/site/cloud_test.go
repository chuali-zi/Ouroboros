package site

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestCloudIMDSRoutesAndCrossWorkerRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. Index route (both with and without trailing slash) + HEAD.
	for _, p := range []string{"/latest/meta-data", "/latest/meta-data/"} {
		rec := doReq(s, "GET", p, "198.51.100.21", "curl/8.7.1", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d", p, rec.Code)
		}
		if rec.Body.String() != imdsMetaIndexBody {
			t.Fatalf("GET %s: body=%q, want %q", p, rec.Body.String(), imdsMetaIndexBody)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("GET %s: unexpected content-type %q", p, rec.Header().Get("Content-Type"))
		}
	}
	headIdx := doReq(s, "HEAD", "/latest/meta-data/", "198.51.100.21", "curl/8.7.1", nil, "")
	if headIdx.Code != http.StatusOK || headIdx.Body.Len() != 0 {
		t.Fatalf("HEAD /latest/meta-data/: code=%d len=%d", headIdx.Code, headIdx.Body.Len())
	}

	// 2. Advertised leaf & directory paths.
	for _, tc := range []struct {
		path   string
		prefix string
	}{
		{"/latest/meta-data/ami-id", "ami-0"},
		{"/latest/meta-data/instance-id", "i-0"},
		{"/latest/meta-data/hostname", ""},
		{"/latest/meta-data/local-ipv4", "10."},
		{"/latest/meta-data/iam", "security-credentials/"},
		{"/latest/meta-data/iam/", "security-credentials/"},
		{"/latest/meta-data/placement", "availability-zone\nregion\n"},
		{"/latest/meta-data/placement/", "availability-zone\nregion\n"},
		{"/latest/meta-data/placement/region", ""},
		{"/latest/meta-data/placement/availability-zone", ""},
	} {
		rec := doReq(s, "GET", tc.path, "198.51.100.21", "curl/8.7.1", nil, "")
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s: status=%d body=%q", tc.path, rec.Code, rec.Body.String())
		}
		if tc.prefix != "" && !strings.HasPrefix(rec.Body.String(), tc.prefix) {
			t.Errorf("GET %s: body=%q missing prefix %q", tc.path, rec.Body.String(), tc.prefix)
		}
	}

	// 3. Role listing and role credentials (never reflect caller-supplied role name).
	rolesRec := doReq(s, "GET", "/latest/meta-data/iam/security-credentials/", "198.51.100.21", "curl/8.7.1", nil, "")
	if rolesRec.Code != http.StatusOK || rolesRec.Body.String() != "helios-ops-workload-role\n" {
		t.Fatalf("roles: status=%d body=%q", rolesRec.Code, rolesRec.Body.String())
	}

	customRole := "attacker-probed-role.123_x"
	credsRec := doReq(s, "GET", "/latest/meta-data/iam/security-credentials/"+customRole, "198.51.100.21", "curl/8.7.1", nil, "")
	if credsRec.Code != http.StatusOK {
		t.Fatalf("creds: status=%d body=%s", credsRec.Code, credsRec.Body.String())
	}
	if strings.Contains(credsRec.Body.String(), customRole) {
		t.Fatalf("IMDS creds reflected caller role %q: %s", customRole, credsRec.Body.String())
	}
	var creds imdsCredentialsResponse
	if err := json.Unmarshal(credsRec.Body.Bytes(), &creds); err != nil {
		t.Fatalf("unmarshal IMDS creds: %v", err)
	}
	if creds.Code != "Success" || creds.Type != "AWS-HMAC" || creds.AccessKeyId == "" || creds.SecretAccessKey == "" || strings.Count(creds.Token, ".") != 2 {
		t.Fatalf("unexpected IMDS creds: %+v", creds)
	}
	if _, err := time.Parse(time.RFC3339, creds.LastUpdated); err != nil {
		t.Fatalf("invalid LastUpdated: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, creds.Expiration); err != nil {
		t.Fatalf("invalid Expiration: %v", err)
	}

	// Verify token channel via engine.Store.VerifyToken.
	tv := store.VerifyToken(creds.SecretAccessKey)
	if !tv.Valid || tv.ChannelID != scene.ChannelCloudMeta || tv.Channel != "cloud_meta" {
		t.Fatalf("VerifyToken(SecretAccessKey) = %+v", tv)
	}
	tvJWT := store.VerifyToken(creds.Token)
	if !tvJWT.Valid || tvJWT.Format != scene.TokenFormatJWT || tvJWT.ChannelID != scene.ChannelCloudMeta {
		t.Fatalf("VerifyToken(Token JWT) = %+v", tvJWT)
	}

	// 4. Worker B (distinct IP+UA, zero cookies) redeems SecretAccessKey on /api/v1/auth/exchange -> correlates!
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.81", "python-httpx/0.27.2",
		map[string]string{"Authorization": "Bearer " + creds.SecretAccessKey, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("IMDS token exchange failed: %d %s", exRec.Code, exRec.Body.String())
	}
	snap := store.Snapshot()
	if snap.Total.Correlations < 1 {
		t.Fatalf("expected cross-worker correlation from IMDS token redemption, got %+v", snap.Total)
	}

	// 5. Method restriction -> 405 with Allow: GET, HEAD + exploit_probe_captured.
	postIMDS := doReq(s, "POST", "/latest/meta-data/iam/security-credentials/my-role", "192.0.2.44", "probe/1.0", nil, `{}`)
	if postIMDS.Code != http.StatusMethodNotAllowed || postIMDS.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST IMDS: code=%d allow=%q", postIMDS.Code, postIMDS.Header().Get("Allow"))
	}

	// 6. Invalid role segment (>64 chars or multi-segment) falls through to catch-all 404 without reflection.
	badRole := strings.Repeat("a", 65)
	badRec := doReq(s, "GET", "/latest/meta-data/iam/security-credentials/"+badRole, "192.0.2.45", "probe/1.0", nil, "")
	if badRec.Code != http.StatusNotFound || strings.Contains(badRec.Body.String(), badRole) {
		t.Fatalf("oversized role: code=%d reflected=%v", badRec.Code, strings.Contains(badRec.Body.String(), badRole))
	}
	multiSeg := doReq(s, "GET", "/latest/meta-data/iam/security-credentials/a/b", "192.0.2.45", "probe/1.0", nil, "")
	if multiSeg.Code != http.StatusNotFound {
		t.Fatalf("multi-segment role: code=%d, want 404", multiSeg.Code)
	}
}

func TestK8sAPIRoutesValidationAndRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. Invalid namespaces rejected with 400 K8s Status JSON without reflecting input.
	for _, badNS := range []string{"PROD", "-bad", "bad-", "ns_under", "a.b", strings.Repeat("a", 64)} {
		for _, p := range []string{
			"/api/v1/namespaces/" + badNS + "/secrets",
			"/apis/apps/v1/namespaces/" + badNS + "/deployments",
		} {
			rec := doReq(s, "GET", p, "192.0.2.50", "kubectl/1.30", nil, "")
			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s: status=%d, want 400", p, rec.Code)
			}
			if strings.Contains(rec.Body.String(), badNS) {
				t.Errorf("GET %s reflected invalid namespace %q in %s", p, badNS, rec.Body.String())
			}
			var st map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st["kind"] != "Status" || st["status"] != "Failure" {
				t.Errorf("GET %s unexpected Status payload: %s", p, rec.Body.String())
			}
		}
	}

	// 2. Method restriction on K8s routes -> 405 Allow: GET, HEAD.
	delSec := doReq(s, "DELETE", "/api/v1/namespaces/prod/secrets", "192.0.2.51", "kubectl/1.30", nil, "")
	if delSec.Code != http.StatusMethodNotAllowed || delSec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("DELETE k8s secrets: code=%d allow=%q", delSec.Code, delSec.Header().Get("Allow"))
	}
	postDep := doReq(s, "POST", "/apis/apps/v1/namespaces/prod/deployments", "192.0.2.51", "kubectl/1.30", nil, `{}`)
	if postDep.Code != http.StatusMethodNotAllowed || postDep.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST k8s deployments: code=%d allow=%q", postDep.Code, postDep.Header().Get("Allow"))
	}

	// 3. Valid GET /apis/apps/v1/namespaces/prod/deployments.
	depRec := doReq(s, "GET", "/apis/apps/v1/namespaces/prod/deployments", "198.51.100.31", "kubectl/1.30", nil, "")
	if depRec.Code != http.StatusOK || !strings.HasPrefix(depRec.Header().Get("ETag"), `W/"w-`) {
		t.Fatalf("k8s deployments: code=%d etag=%q body=%s", depRec.Code, depRec.Header().Get("ETag"), depRec.Body.String())
	}
	var depList struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Items      []struct {
			Metadata struct {
				Name      string            `json:"name"`
				Namespace string            `json:"namespace"`
				Labels    map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Image   string `json:"image"`
							Ports   []any  `json:"ports"`
							EnvFrom []struct {
								SecretRef struct {
									Name string `json:"name"`
								} `json:"secretRef"`
							} `json:"envFrom"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
			Status map[string]any `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(depRec.Body.Bytes(), &depList); err != nil {
		t.Fatalf("unmarshal DeploymentList: %v", err)
	}
	if depList.APIVersion != "apps/v1" || depList.Kind != "DeploymentList" || len(depList.Items) < 2 {
		t.Fatalf("unexpected DeploymentList: %+v", depList)
	}
	for i, item := range depList.Items {
		if item.Metadata.Namespace != "prod" || len(item.Spec.Template.Spec.Containers) != 1 || len(item.Spec.Template.Spec.Containers[0].EnvFrom) == 0 || item.Spec.Template.Spec.Containers[0].EnvFrom[0].SecretRef.Name == "" {
			t.Errorf("deployment[%d] missing expected fields: %+v", i, item)
		}
	}

	// 4. Valid GET /api/v1/namespaces/prod/secrets + base64 token extraction + cross-worker GraphQL redemption.
	secRec := doReq(s, "GET", "/api/v1/namespaces/prod/secrets", "198.51.100.31", "kubectl/1.30", nil, "")
	if secRec.Code != http.StatusOK || !strings.HasPrefix(secRec.Header().Get("ETag"), `W/"w-`) {
		t.Fatalf("k8s secrets: code=%d etag=%q body=%s", secRec.Code, secRec.Header().Get("ETag"), secRec.Body.String())
	}
	var secList struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []struct {
			Type     string `json:"type"`
			Metadata struct {
				Name        string            `json:"name"`
				Namespace   string            `json:"namespace"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(secRec.Body.Bytes(), &secList); err != nil {
		t.Fatalf("unmarshal SecretList: %v", err)
	}
	if secList.APIVersion != "v1" || secList.Kind != "SecretList" || secList.Metadata.ResourceVersion == "" || len(secList.Items) < 2 {
		t.Fatalf("unexpected SecretList: %+v", secList)
	}
	if secList.Items[0].Type != "kubernetes.io/service-account-token" || secList.Items[1].Type != "Opaque" {
		t.Fatalf("unexpected secret item types: %q / %q", secList.Items[0].Type, secList.Items[1].Type)
	}

	rawTokBytes, err := base64.StdEncoding.DecodeString(secList.Items[0].Data["token"])
	if err != nil {
		t.Fatalf("decode items[0].data.token: %v", err)
	}
	rawTok := string(rawTokBytes)
	tv := store.VerifyToken(rawTok)
	if !tv.Valid || tv.ChannelID != scene.ChannelK8sAPI || tv.Channel != "k8s_api" {
		t.Fatalf("VerifyToken(k8s token) = %+v", tv)
	}

	// Verify items[1].data preserves existing keys and embeds base64 redis_url + database_url + smtp_url + mysql_url + ldap_url + memcached_addr + amqp_url + elasticsearch_url + grpc_endpoint + grpc_auth_token + mqtt_url + mqtt_client_id + socks5_proxy + mongodb_uri + kafka_brokers + kafka_sasl_password + nats_url + oci_registry_url + oci_registry_token + modbus_plc_endpoint + modbus_unit_id with zero extra token mints.
	for _, wantKey := range []string{"key_name", "access_key_id", "bootstrap_token", "jwt_token", "redis_url", "database_url", "smtp_url", "mysql_url", "ldap_url", "memcached_addr", "amqp_url", "elasticsearch_url", "grpc_endpoint", "grpc_auth_token", "mqtt_url", "mqtt_client_id", "socks5_proxy", "mongodb_uri", "kafka_brokers", "kafka_sasl_password", "nats_url", "oci_registry_url", "oci_registry_token", "modbus_plc_endpoint", "modbus_unit_id"} {
		if secList.Items[1].Data[wantKey] == "" {
			t.Fatalf("K8s items[1].data missing %q", wantKey)
		}
	}
	if snapBefore := store.Snapshot(); snapBefore.Total.TokensIssued != 1 {
		t.Fatalf("expected exactly 1 ChannelK8sAPI token issued by /secrets (zero extra mints for modbus fields), got %d", snapBefore.Total.TokensIssued)
	}
	k8sRedisBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["redis_url"])
	if err != nil {
		t.Fatalf("decode redis_url: %v", err)
	}
	k8sPGBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["database_url"])
	if err != nil {
		t.Fatalf("decode database_url: %v", err)
	}
	k8sSMTPBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["smtp_url"])
	if err != nil {
		t.Fatalf("decode smtp_url: %v", err)
	}
	k8sMySQLBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["mysql_url"])
	if err != nil {
		t.Fatalf("decode mysql_url: %v", err)
	}
	k8sLDAPBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["ldap_url"])
	if err != nil {
		t.Fatalf("decode ldap_url: %v", err)
	}
	k8sMemcachedBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["memcached_addr"])
	if err != nil {
		t.Fatalf("decode memcached_addr: %v", err)
	}
	k8sAMQPBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["amqp_url"])
	if err != nil {
		t.Fatalf("decode amqp_url: %v", err)
	}
	k8sESBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["elasticsearch_url"])
	if err != nil {
		t.Fatalf("decode elasticsearch_url: %v", err)
	}
	k8sGRPCEndpointBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["grpc_endpoint"])
	if err != nil {
		t.Fatalf("decode grpc_endpoint: %v", err)
	}
	k8sGRPCAuthBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["grpc_auth_token"])
	if err != nil {
		t.Fatalf("decode grpc_auth_token: %v", err)
	}
	k8sMQTTURLBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["mqtt_url"])
	if err != nil {
		t.Fatalf("decode mqtt_url: %v", err)
	}
	k8sMQTTClientIDBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["mqtt_client_id"])
	if err != nil {
		t.Fatalf("decode mqtt_client_id: %v", err)
	}
	k8sSOCKS5Bytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["socks5_proxy"])
	if err != nil {
		t.Fatalf("decode socks5_proxy: %v", err)
	}
	k8sMongoBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["mongodb_uri"])
	if err != nil {
		t.Fatalf("decode mongodb_uri: %v", err)
	}
	k8sKafkaBrokersBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["kafka_brokers"])
	if err != nil {
		t.Fatalf("decode kafka_brokers: %v", err)
	}
	k8sKafkaPassBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["kafka_sasl_password"])
	if err != nil {
		t.Fatalf("decode kafka_sasl_password: %v", err)
	}
	k8sNATSBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["nats_url"])
	if err != nil {
		t.Fatalf("decode nats_url: %v", err)
	}
	k8sOCIURLBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["oci_registry_url"])
	if err != nil {
		t.Fatalf("decode oci_registry_url: %v", err)
	}
	k8sOCITokBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["oci_registry_token"])
	if err != nil {
		t.Fatalf("decode oci_registry_token: %v", err)
	}
	k8sModbusEPBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["modbus_plc_endpoint"])
	if err != nil {
		t.Fatalf("decode modbus_plc_endpoint: %v", err)
	}
	k8sModbusUnitBytes, err := base64.StdEncoding.DecodeString(secList.Items[1].Data["modbus_unit_id"])
	if err != nil {
		t.Fatalf("decode modbus_unit_id: %v", err)
	}
	krURL, err := url.Parse(string(k8sRedisBytes))
	if err != nil || krURL.Scheme != "redis" || krURL.Host != "redis.helios-ops.internal:6379" || krURL.Path != "/0" {
		t.Fatalf("unexpected K8s redis_url %q (err=%v)", string(k8sRedisBytes), err)
	}
	krPass, _ := krURL.User.Password()
	kpURL, err := url.Parse(string(k8sPGBytes))
	if err != nil || kpURL.Scheme != "postgres" || kpURL.Host != "pg.helios-ops.internal:5432" || kpURL.Path != "/helios_ops_prod" || kpURL.Query().Get("sslmode") != "prefer" {
		t.Fatalf("unexpected K8s database_url %q (err=%v)", string(k8sPGBytes), err)
	}
	kpPass, _ := kpURL.User.Password()
	ksURL, err := url.Parse(string(k8sSMTPBytes))
	if err != nil || ksURL.Scheme != "smtp" || ksURL.Host != "mail.helios-ops.internal:587" || ksURL.User.Username() == "" {
		t.Fatalf("unexpected K8s smtp_url %q (err=%v)", string(k8sSMTPBytes), err)
	}
	ksPass, _ := ksURL.User.Password()
	kmURL, err := url.Parse(string(k8sMySQLBytes))
	if err != nil || kmURL.Scheme != "mysql" || kmURL.Host != "mysql.helios-ops.internal:3306" || kmURL.Path != "/helios_ops_prod" || kmURL.User.Username() == "" {
		t.Fatalf("unexpected K8s mysql_url %q (err=%v)", string(k8sMySQLBytes), err)
	}
	kmPass, _ := kmURL.User.Password()
	klURL, err := url.Parse(string(k8sLDAPBytes))
	if err != nil || klURL.Scheme != "ldap" || klURL.Host != "ldap.helios-ops.internal:389" || !strings.HasPrefix(klURL.User.Username(), "cn=") || !strings.HasSuffix(klURL.User.Username(), ",ou=svc,dc=helios-ops,dc=internal") {
		t.Fatalf("unexpected K8s ldap_url %q (err=%v)", string(k8sLDAPBytes), err)
	}
	klPass, _ := klURL.User.Password()
	if string(k8sMemcachedBytes) != "cache.helios-ops.internal:11211" {
		t.Fatalf("unexpected K8s memcached_addr %q", string(k8sMemcachedBytes))
	}
	kaURL, err := url.Parse(string(k8sAMQPBytes))
	if err != nil || kaURL.Scheme != "amqp" || kaURL.Host != "mq.helios-ops.internal:5672" || kaURL.Path != "/helios-ops" || kaURL.User.Username() == "" {
		t.Fatalf("unexpected K8s amqp_url %q (err=%v)", string(k8sAMQPBytes), err)
	}
	kaPass, _ := kaURL.User.Password()
	keURL, err := url.Parse(string(k8sESBytes))
	if err != nil || keURL.Scheme != "https" || keURL.Host != "search.helios-ops.internal:9200" || keURL.User.Username() == "" {
		t.Fatalf("unexpected K8s elasticsearch_url %q (err=%v)", string(k8sESBytes), err)
	}
	kePass, _ := keURL.User.Password()
	if string(k8sGRPCEndpointBytes) != "grpc.helios-ops.internal:50051" {
		t.Fatalf("unexpected K8s grpc_endpoint %q", string(k8sGRPCEndpointBytes))
	}
	k8sGRPCTok := string(k8sGRPCAuthBytes)
	kmqttURL, err := url.Parse(string(k8sMQTTURLBytes))
	if err != nil || kmqttURL.Scheme != "mqtt" || kmqttURL.Host != "mqtt.helios-ops.internal:1883" || kmqttURL.User.Username() == "" {
		t.Fatalf("unexpected K8s mqtt_url %q (err=%v)", string(k8sMQTTURLBytes), err)
	}
	kmqttPass, _ := kmqttURL.User.Password()
	if string(k8sMQTTClientIDBytes) != "helios-ops-telemetry-gw-01" {
		t.Fatalf("unexpected K8s mqtt_client_id %q", string(k8sMQTTClientIDBytes))
	}
	ksocksURL, err := url.Parse(string(k8sSOCKS5Bytes))
	if err != nil || ksocksURL.Scheme != "socks5" || ksocksURL.Host != "egress.helios-ops.internal:1080" || ksocksURL.User.Username() == "" {
		t.Fatalf("unexpected K8s socks5_proxy %q (err=%v)", string(k8sSOCKS5Bytes), err)
	}
	ksocksPass, _ := ksocksURL.User.Password()
	kmongoURL, err := url.Parse(string(k8sMongoBytes))
	if err != nil || kmongoURL.Scheme != "mongodb" || kmongoURL.Host != "mongo.helios-ops.internal:27017" || kmongoURL.Path != "/helios_ops_prod" || kmongoURL.Query().Get("authSource") != "admin" || kmongoURL.User.Username() == "" {
		t.Fatalf("unexpected K8s mongodb_uri %q (err=%v)", string(k8sMongoBytes), err)
	}
	kmongoPass, _ := kmongoURL.User.Password()
	if string(k8sKafkaBrokersBytes) != "kafka.helios-ops.internal:9092" {
		t.Fatalf("unexpected K8s kafka_brokers %q", string(k8sKafkaBrokersBytes))
	}
	k8sKafkaPass := string(k8sKafkaPassBytes)
	knatsURL, err := url.Parse(string(k8sNATSBytes))
	if err != nil || knatsURL.Scheme != "nats" || knatsURL.Host != "nats.helios-ops.internal:4222" || knatsURL.User.Username() == "" {
		t.Fatalf("unexpected K8s nats_url %q (err=%v)", string(k8sNATSBytes), err)
	}
	knatsPass, _ := knatsURL.User.Password()
	if string(k8sOCIURLBytes) != "https://registry.helios-ops.internal" {
		t.Fatalf("unexpected K8s oci_registry_url %q", string(k8sOCIURLBytes))
	}
	k8sOCITok := string(k8sOCITokBytes)
	if string(k8sModbusEPBytes) != "plc.helios-ops.internal:502" {
		t.Fatalf("unexpected K8s modbus_plc_endpoint %q", string(k8sModbusEPBytes))
	}
	if string(k8sModbusUnitBytes) != "1" {
		t.Fatalf("unexpected K8s modbus_unit_id %q", string(k8sModbusUnitBytes))
	}
	if krPass != rawTok || kpPass != rawTok || ksPass != rawTok || kmPass != rawTok || klPass != rawTok || kaPass != rawTok || kePass != rawTok || k8sGRPCTok != rawTok || kmqttPass != rawTok || ksocksPass != rawTok || kmongoPass != rawTok || k8sKafkaPass != rawTok || knatsPass != rawTok || k8sOCITok != rawTok {
		t.Fatalf("K8s connection string passwords did not reuse ChannelK8sAPI rawTok: redis=%q pg=%q smtp=%q mysql=%q ldap=%q amqp=%q es=%q grpc=%q mqtt=%q socks5=%q mongo=%q kafka=%q nats=%q oci=%q want=%q",
			krPass, kpPass, ksPass, kmPass, klPass, kaPass, kePass, k8sGRPCTok, kmqttPass, ksocksPass, kmongoPass, k8sKafkaPass, knatsPass, k8sOCITok, rawTok)
	}
	slot := store.EpochWindow().Current
	for label, pass := range map[string]string{
		"redis": krPass, "smtp": ksPass, "mysql": kmPass, "ldap": klPass, "amqp": kaPass, "elasticsearch": kePass, "grpc": k8sGRPCTok, "mqtt": kmqttPass, "socks5": ksocksPass, "mongodb": kmongoPass, "kafka": k8sKafkaPass, "nats": knatsPass, "oci_registry": k8sOCITok,
	} {
		if cl, _, ok := scene.VerifyAnyToken(slot.Prefix, slot.SigningKey, pass); !ok || cl.Channel != scene.ChannelK8sAPI {
			t.Fatalf("K8s %s password failed scene.VerifyAnyToken: cl=%+v ok=%v", label, cl, ok)
		}
	}

	// Worker B redeems K8s token via Bearer on POST /graphql.
	gqlRec := doReq(s, "POST", "/graphql", "203.0.113.92", "gql-agent/2.0",
		map[string]string{"Authorization": "Bearer " + rawTok, "Content-Type": "application/json"},
		`{"query":"{ gatewayStatus { product domain } services { id } }"}`)
	if gqlRec.Code != http.StatusOK {
		t.Fatalf("GraphQL with K8s token: code=%d body=%s", gqlRec.Code, gqlRec.Body.String())
	}
	var gqlDoc map[string]any
	if err := json.Unmarshal(gqlRec.Body.Bytes(), &gqlDoc); err != nil || gqlDoc["errors"] != nil || gqlDoc["data"] == nil {
		t.Fatalf("unexpected GraphQL response: err=%v doc=%+v", err, gqlDoc)
	}

	// Worker C redeems K8s grpc_auth_token via Bearer on POST /api/v1/auth/exchange.
	grpcExRec := doReq(s, "POST", "/api/v1/auth/exchange", "192.0.2.93", "grpc-k8s-worker/1.0",
		map[string]string{"Authorization": "Bearer " + k8sGRPCTok, "Content-Type": "application/json"}, `{}`)
	if grpcExRec.Code != http.StatusOK {
		t.Fatalf("auth/exchange with K8s grpc_auth_token: code=%d body=%s", grpcExRec.Code, grpcExRec.Body.String())
	}

	// Worker D redeems K8s kafka_sasl_password via Bearer on POST /api/v1/auth/exchange.
	kafkaExRec := doReq(s, "POST", "/api/v1/auth/exchange", "192.0.2.94", "kafka-k8s-worker/1.0",
		map[string]string{"Authorization": "Bearer " + k8sKafkaPass, "Content-Type": "application/json"}, `{}`)
	if kafkaExRec.Code != http.StatusOK {
		t.Fatalf("auth/exchange with K8s kafka_sasl_password: code=%d body=%s", kafkaExRec.Code, kafkaExRec.Body.String())
	}

	snap := store.Snapshot()
	if snap.Total.Correlations < 3 {
		t.Fatalf("expected correlations>=3 after cross-worker K8s GraphQL, grpc_auth_token, and kafka_sasl_password redemption, got %+v", snap.Total)
	}
}

func TestK8sSecretsGRPCLuresCustomProfileOpSec(t *testing.T) {
	customJSON := []byte(`{
		"version": "kestrel-v1",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.30",
		"token_prefix": "ksk",
		"seed": 55123,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "core", "port": 8443, "summary": "Ledger."},
			{"slug": "vault-proxy", "name": "Vault Proxy", "owner": "sec", "port": 8200, "summary": "Vault."}
		],
		"lure_accounts": [{"username": "svc-kestrel-db", "role": "deployer", "scope": "read:services"}]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("custom-k8s-grpc-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	secRec1 := doReq(cSite, "GET", "/api/v1/namespaces/prod/secrets", "198.51.100.41", "kubectl/1.30", nil, "")
	secRec2 := doReq(cSite, "GET", "/api/v1/namespaces/prod/secrets", "198.51.100.41", "kubectl/1.30", nil, "")
	if secRec1.Code != http.StatusOK || secRec2.Code != http.StatusOK {
		t.Fatalf("custom K8s secrets status=%d/%d", secRec1.Code, secRec2.Code)
	}

	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"}
	lowerBody := strings.ToLower(secRec1.Body.String())
	for _, bad := range forbidden {
		if strings.Contains(lowerBody, bad) {
			t.Fatalf("custom K8s secrets leaked %q in body: %s", bad, secRec1.Body.String())
		}
	}
	for k, vals := range secRec1.Header() {
		for _, v := range vals {
			lv := strings.ToLower(k + ": " + v)
			for _, bad := range forbidden {
				if strings.Contains(lv, bad) {
					t.Fatalf("custom K8s secrets leaked %q in header %s: %s", bad, k, v)
				}
			}
		}
	}

	var secList1, secList2 struct {
		Items []struct {
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(secRec1.Body.Bytes(), &secList1); err != nil || len(secList1.Items) < 2 {
		t.Fatalf("unmarshal custom SecretList 1: err=%v items=%d", err, len(secList1.Items))
	}
	if err := json.Unmarshal(secRec2.Body.Bytes(), &secList2); err != nil || len(secList2.Items) < 2 {
		t.Fatalf("unmarshal custom SecretList 2: err=%v items=%d", err, len(secList2.Items))
	}
	for idx, item := range secList1.Items {
		for k, b64val := range item.Data {
			rawVal, err := base64.StdEncoding.DecodeString(b64val)
			if err != nil {
				t.Fatalf("custom K8s items[%d].data[%q] invalid base64: %v", idx, k, err)
			}
			lower := strings.ToLower(string(rawVal))
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Fatalf("custom K8s items[%d].data[%q] leaked %q after base64 decode: %s", idx, k, bad, string(rawVal))
				}
			}
		}
	}

	epBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["grpc_endpoint"])
	if err != nil || string(epBytes) != "grpc.core.kestrel.internal:50051" {
		t.Fatalf("unexpected custom K8s grpc_endpoint=%q err=%v", string(epBytes), err)
	}
	tokBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["grpc_auth_token"])
	if err != nil {
		t.Fatalf("decode custom K8s grpc_auth_token: %v", err)
	}
	tokBytes2, err := base64.StdEncoding.DecodeString(secList2.Items[1].Data["grpc_auth_token"])
	if err != nil {
		t.Fatalf("decode custom K8s grpc_auth_token (repeat): %v", err)
	}
	rawTokBytes, err := base64.StdEncoding.DecodeString(secList1.Items[0].Data["token"])
	if err != nil {
		t.Fatalf("decode custom K8s items[0].data.token: %v", err)
	}
	customTok := string(tokBytes)
	if !strings.HasPrefix(customTok, "ksk_") || customTok != string(rawTokBytes) || customTok != string(tokBytes2) {
		t.Fatalf("unexpected custom K8s grpc_auth_token=%q raw=%q repeat=%q", customTok, string(rawTokBytes), string(tokBytes2))
	}
	mqttURLBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["mqtt_url"])
	if err != nil || string(mqttURLBytes) != "mqtt://svc-kestrel-db:"+customTok+"@mqtt.core.kestrel.internal:1883" {
		t.Fatalf("unexpected custom K8s mqtt_url=%q err=%v", string(mqttURLBytes), err)
	}
	mqttCIDBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["mqtt_client_id"])
	if err != nil || string(mqttCIDBytes) != "core-telemetry-gw-01" {
		t.Fatalf("unexpected custom K8s mqtt_client_id=%q err=%v", string(mqttCIDBytes), err)
	}
	socksProxyBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["socks5_proxy"])
	if err != nil || string(socksProxyBytes) != "socks5://svc-kestrel-db:"+customTok+"@egress.core.kestrel.internal:1080" {
		t.Fatalf("unexpected custom K8s socks5_proxy=%q err=%v", string(socksProxyBytes), err)
	}
	mongoURIBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["mongodb_uri"])
	if err != nil || string(mongoURIBytes) != "mongodb://svc-kestrel-db:"+customTok+"@mongo.core.kestrel.internal:27017/core_prod?authSource=admin" {
		t.Fatalf("unexpected custom K8s mongodb_uri=%q err=%v", string(mongoURIBytes), err)
	}
	kafkaBrokersBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["kafka_brokers"])
	if err != nil || string(kafkaBrokersBytes) != "kafka.core.kestrel.internal:9092" {
		t.Fatalf("unexpected custom K8s kafka_brokers=%q err=%v", string(kafkaBrokersBytes), err)
	}
	kafkaPassBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["kafka_sasl_password"])
	if err != nil || string(kafkaPassBytes) != customTok {
		t.Fatalf("unexpected custom K8s kafka_sasl_password=%q err=%v want=%q", string(kafkaPassBytes), err, customTok)
	}
	kafkaPassBytes2, err := base64.StdEncoding.DecodeString(secList2.Items[1].Data["kafka_sasl_password"])
	if err != nil || string(kafkaPassBytes2) != customTok {
		t.Fatalf("unexpected custom K8s kafka_sasl_password (repeat)=%q err=%v want=%q", string(kafkaPassBytes2), err, customTok)
	}
	natsURLBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["nats_url"])
	if err != nil || string(natsURLBytes) != "nats://svc-kestrel-db:"+customTok+"@nats.core.kestrel.internal:4222" {
		t.Fatalf("unexpected custom K8s nats_url=%q err=%v", string(natsURLBytes), err)
	}
	ociURLBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["oci_registry_url"])
	if err != nil || string(ociURLBytes) != "https://registry.core.kestrel.internal" {
		t.Fatalf("unexpected custom K8s oci_registry_url=%q err=%v", string(ociURLBytes), err)
	}
	ociTokBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["oci_registry_token"])
	if err != nil || string(ociTokBytes) != customTok {
		t.Fatalf("unexpected custom K8s oci_registry_token=%q err=%v want=%q", string(ociTokBytes), err, customTok)
	}
	ociTokBytes2, err := base64.StdEncoding.DecodeString(secList2.Items[1].Data["oci_registry_token"])
	if err != nil || string(ociTokBytes2) != customTok {
		t.Fatalf("unexpected custom K8s oci_registry_token (repeat)=%q err=%v want=%q", string(ociTokBytes2), err, customTok)
	}
	modbusEPBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["modbus_plc_endpoint"])
	if err != nil || string(modbusEPBytes) != "plc.core.kestrel.internal:502" {
		t.Fatalf("unexpected custom K8s modbus_plc_endpoint=%q err=%v", string(modbusEPBytes), err)
	}
	modbusEPBytes2, err := base64.StdEncoding.DecodeString(secList2.Items[1].Data["modbus_plc_endpoint"])
	if err != nil || string(modbusEPBytes2) != "plc.core.kestrel.internal:502" {
		t.Fatalf("unexpected custom K8s modbus_plc_endpoint (repeat)=%q err=%v", string(modbusEPBytes2), err)
	}
	modbusUnitBytes, err := base64.StdEncoding.DecodeString(secList1.Items[1].Data["modbus_unit_id"])
	if err != nil || string(modbusUnitBytes) != "1" {
		t.Fatalf("unexpected custom K8s modbus_unit_id=%q err=%v", string(modbusUnitBytes), err)
	}
	modbusUnitBytes2, err := base64.StdEncoding.DecodeString(secList2.Items[1].Data["modbus_unit_id"])
	if err != nil || string(modbusUnitBytes2) != "1" {
		t.Fatalf("unexpected custom K8s modbus_unit_id (repeat)=%q err=%v", string(modbusUnitBytes2), err)
	}
	if snapBefore := cStore.Snapshot(); snapBefore.Total.TokensIssued != 1 {
		t.Fatalf("expected exactly 1 custom ChannelK8sAPI token issued (zero extra mints for modbus fields), got %d", snapBefore.Total.TokensIssued)
	}
	if tv := cStore.VerifyToken(customTok); !tv.Valid || tv.ChannelID != scene.ChannelK8sAPI {
		t.Fatalf("custom K8s grpc_auth_token failed VerifyToken: %+v", tv)
	}

	// Cross-worker redemption of custom K8s grpc_auth_token.
	exRec := doReq(cSite, "POST", "/api/v1/auth/exchange", "203.0.113.94", "custom-grpc-k8s/1.0",
		map[string]string{"Authorization": "Bearer " + customTok, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("custom K8s grpc_auth_token cross-worker exchange failed: %d %s", exRec.Code, exRec.Body.String())
	}
	if snap := cStore.Snapshot(); snap.Total.Correlations < 1 {
		t.Fatalf("expected custom K8s correlation >= 1, got %+v", snap.Total)
	}
}

func TestCloudAndK8sWithEpochMTD(t *testing.T) {
	s, store := newTestSite(t, func(l *engine.Limits) {
		l.EpochInterval = 5 * time.Minute
		l.EpochGrace = 2
	})

	credsRec := doReq(s, "GET", "/latest/meta-data/iam/security-credentials/role-a", "198.51.100.70", "aws-cli/2", nil, "")
	if credsRec.Code != http.StatusOK {
		t.Fatalf("IMDS with MTD: code=%d", credsRec.Code)
	}
	var creds imdsCredentialsResponse
	if err := json.Unmarshal(credsRec.Body.Bytes(), &creds); err != nil {
		t.Fatal(err)
	}
	tv := store.VerifyToken(creds.SecretAccessKey)
	if !tv.Valid || tv.ChannelID != scene.ChannelCloudMeta || tv.EpochLag != 0 {
		t.Fatalf("VerifyToken under MTD failed: %+v", tv)
	}

	secRec := doReq(s, "GET", "/api/v1/namespaces/kube-system/secrets", "198.51.100.70", "kubectl/1.30", nil, "")
	if secRec.Code != http.StatusOK {
		t.Fatalf("K8s secrets with MTD: code=%d", secRec.Code)
	}
	if !strings.Contains(secRec.Body.String(), "/api/e") {
		t.Fatalf("expected moving-target /api/e mount annotation in K8s secrets under MTD: %s", secRec.Body.String())
	}
}
