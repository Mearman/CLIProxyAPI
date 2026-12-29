# Quota-aware routing

Clients can send `X-Workload-Project` and `X-Workload-Repo` on requests to the proxy. Use opaque slugs or an owner/repo pair, up to 128 ASCII letters, digits, dots, underscores, slashes and hyphens. The proxy strips every `X-Workload-*` header on arrival. These are reporting labels. Only the authenticated key can identify an authorised borrower. For clients without project headers, `access.client-key-projects` maps a client key to its reporting label independently of borrowing. A reporting entry grants no prefix or reserve access. If the key also has a borrower mapping, the project must match.

With `routing.session-affinity`, set `routing.trend-aware: true` to rank unbound requests within the eligible priority tier. A binding wins until the session ends or fails over. Missing readings keep the ordinary selector. Set `routing.poll-quota: true` to refresh idle OAuth accounts. The read-only `GET /v1/quota` accepts a client key and reports visible accounts with fresh limits in version 1 format. Percentages are on a 0 to 100 scale. The limiting window determines spare percentage points per hour after projected demand. The forecast uses the highest measured rate across recent, daily, weekly and comparable UTC hours, ignoring deltas across resets.

Quota history uses a local rolling week under `.quota` in the auth directory and hourly per-process objects under `shared/quota/v1/` when using the shared store. Apply the store's retention policy to this prefix. These objects include account IDs and workload labels. Restrict store access accordingly.

## Dedicated reserves

Leave `routing.reserves` absent for the normal prefix-only behaviour. With forced model prefixes and session affinity enabled, a reserve is keyed by the existing prefix restricted under `access.prefix-client-keys`. Its `dedicated_for` names the owner. Keep the owner key separate from borrower keys. Owners retain the explicit prefix. Borrowers use the unprefixed model. OAuth grants remain independent.

Borrowing requires an explicit `borrow_policy` with `enabled: true`, `owner: proxy`, an exact `projects` list, a `client_projects` mapping from each authorised client key to its project, and positive `reserve_7d_percent` and `ceiling_5h_percent` below 100. Configure a reserve in only one layer. A borrower needs both fresh windows, weekly history and strictly more than the forecast plus reserve remaining. Borrowing closes at the short-window ceiling. These are admission limits on observed usage. An in-flight request can still cross a threshold.

Fleet activity includes demand for each account, repository and project within the query period. It sums labelled request tokens over the latest hour, day and week, and groups the week by UTC hour and weekday (Sunday is zero). The reporting period bounds every total. The quota forecast uses measured account utilisation, including owner traffic outside the proxy. It never charges a shared account delta to the last request.
