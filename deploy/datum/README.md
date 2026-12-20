# Deploying on Datum Cloud

seamlessd runs on [Datum Cloud](https://www.datum.net) Compute behind a
Datum load balancer (an `HTTPProxy`), which ends TLS and sends plain HTTP
to the instances with the client's `Host` header.

| Directory | Host name | Datum project |
|---|---|---|
| [`staging`](staging) | `connect.staging.seamlessconnect.org`, `playground.staging.seamlessconnect.org` | Seamless Connect (`org-hstbm/project-twczf`) |

CI publishes `ghcr.io/seamless-connect/seamlessd` from `main`, tagged
`sha-<commit>` and `main`.

## Roll out

```sh
datumctl ctx use org-hstbm/project-twczf
datumctl apply -k deploy/datum/staging --dry-run=server
datumctl apply -k deploy/datum/staging
datumctl get workload seamlessd
```

To roll out a specific build, set `newTag` in `kustomization.yaml` to its
`sha-<commit>` tag and apply again.

## First time

1. Make the `seamlessd` package public in the organization's GitHub
   packages, so Datum can pull it without credentials.
2. Apply as above.
3. Publish the DNS records Datum asks for, as DNS-only records (no
   Cloudflare proxy):

   ```sh
   datumctl get domain seamlessconnect-org -o yaml    # status.verification: the TXT record
   datumctl get httpproxy seamlessd -o yaml           # status.hostnameStatuses[].dnsRecords
   ```

   The second lists the `CNAME` for the host name, and any record the
   certificate needs. Each record's `state` turns `Present` once Datum sees
   it.
4. Check:

   ```sh
   curl -sSI https://connect.staging.seamlessconnect.org/healthz
   ```

## Secrets

The Secret `seamlessd` holds what must not be in this repository: the
session keys and the drivers' OAuth clients. The workload reads each of its
keys as an environment variable, and its container does not start without
it, so create it before the first apply that needs it:

```sh
read -s "DNSIMPLE_SECRET?DNSimple client secret: "; echo
read -s "DOMAINCHIEF_SECRET?Domain Chief client secret: "; echo
datumctl apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: seamlessd
type: Opaque
stringData:
  SEAMLESS_SESSION_KEYS: "$(openssl rand -base64 32)"
  SEAMLESS_DNSIMPLE_CLIENT_ID: "<DNSimple sandbox client ID>"
  SEAMLESS_DNSIMPLE_CLIENT_SECRET: "$DNSIMPLE_SECRET"
  SEAMLESS_DOMAINCHIEF_CLIENT_ID: "<Account Chief client ID>"
  SEAMLESS_DOMAINCHIEF_CLIENT_SECRET: "$DOMAINCHIEF_SECRET"
EOF
unset DNSIMPLE_SECRET DOMAINCHIEF_SECRET
datumctl describe secret seamlessd    # key names and sizes, no values
```

`read -s` (zsh) keeps the secrets out of the shell history. Each OAuth
client's redirect URL is the connect URL and `/oauth/<driver>/callback`,
such as `https://connect.staging.seamlessconnect.org/oauth/dnsimple/callback`.

An instance reads the Secret when it starts, so roll the instances after a
change. To rotate the session keys without ending sign-ins in progress, set
`SEAMLESS_SESSION_KEYS` to `old,new`, then to `new,old` once every instance
runs with the first.

## Things to know

- Instances have IPv6 addresses only. IPv4-only providers are reached
  through NAT64 (`64:ff9b::/96`), which `dc/discovery` allows for public
  IPv4 addresses.
- Datum's edge ends a response after about 15 seconds; seamlessd's own
  budget per request is 12.
- There are no health probes: Datum counts an instance ready once its
  container runs. With one instance, a rollout leaves the service
  answering 503 for about half a minute.
- The client's address is the last entry of `X-Forwarded-For`; earlier
  entries come from the client.
- Outbound traffic leaves from addresses shared with other Datum customers.
