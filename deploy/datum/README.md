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
