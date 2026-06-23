# vsdm2-client

```bash
git submodule update --init --recursive
```

```bash
./mvnw clean install
```

```bash
env \
  CONNECTOR_END_POINT_URL='https://<konnektor-host>:443' \
  CONNECTOR_SECURE_KEYSTORE='<path-to-smcb-keystore.p12>' \
  CONNECTOR_SECURE_KEYSTORE_PASSWORD='<keystore-password>' \
  CONTEXT_MANDANT_ID='<mandant-id>' \
  CONTEXT_CLIENT_SYSTEM_ID='<client-system-id>' \
  CONTEXT_WORKPLACE_ID='<workplace-id>' \
  CONTEXT_SMCB_CARD_HANDLE='<smcb-card-handle>' \
  VSDM_SERVER_URL='https://vsdm-dev.tk.de' \
  ./mvnw quarkus:dev -pl vsdm2-client -am
```

```bash
curl -X POST http://localhost:8083/vsdm/read \
  -H 'Content-Type: application/json' \
  -d '{"poppToken":"<JWT from popp-client>"}'
```
