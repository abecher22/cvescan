package osv

import (
	"context"
	"encoding/json"
	"fmt"
)

// batchQueryLimit is the maximum number of package queries sent in one
// /v1/querybatch request. OSV accepts large batches, but a modest chunk
// leaves headroom under the API's request limits and keeps each cached
// response small.
const batchQueryLimit = 1000

// PackageQuery is one package to look up in a batch query.
type PackageQuery struct {
	Ecosystem string
	Name      string
	Version   string
}

// batchRequest is the body of a /v1/querybatch call: a list of the same
// per-package queries the /v1/query endpoint takes.
type batchRequest struct {
	Queries []queryRequest `json:"queries"`
}

// batchResponse is the response of a /v1/querybatch call. Its results align
// by index with the queries.
type batchResponse struct {
	Results []queryResponse `json:"results"`
}

// QueryBatch returns the advisories affecting each package in queries. The
// returned slices align by index with queries. Queries are sent in chunks of
// batchQueryLimit; a chunk that fails falls back to one request per package,
// so a batch hiccup never aborts the scan.
func (c *Client) QueryBatch(ctx context.Context, queries []PackageQuery) ([][]Vuln, error) {
	results := make([][]Vuln, len(queries))
	for start := 0; start < len(queries); start += batchQueryLimit {
		end := min(start+batchQueryLimit, len(queries))
		chunk := queries[start:end]
		vulns, err := c.queryBatchChunk(ctx, chunk)
		if err != nil {
			// The batch endpoint failed for this chunk; fall back to one
			// request per package so the scan still completes.
			for i, q := range chunk {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				v, verr := c.Query(ctx, q.Ecosystem, q.Name, q.Version)
				if verr != nil {
					return nil, verr
				}
				results[start+i] = v
			}
			continue
		}
		copy(results[start:end], vulns)
	}
	return results, nil
}

// queryBatchChunk sends one chunk of queries to /v1/querybatch and returns
// the advisories for each, in order. A response whose result count does not
// match the query count is an error, so a truncated batch is never mistaken
// for a clean one.
func (c *Client) queryBatchChunk(ctx context.Context, chunk []PackageQuery) ([][]Vuln, error) {
	reqs := make([]queryRequest, len(chunk))
	for i, q := range chunk {
		reqs[i] = queryRequest{
			Package: packageRef{Name: q.Name, Ecosystem: q.Ecosystem},
			Version: q.Version,
		}
	}
	body, err := c.get(ctx, "/querybatch", batchRequest{Queries: reqs})
	if err != nil {
		return nil, err
	}
	var resp batchResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decoding OSV batch response: %w", err)
	}
	if len(resp.Results) != len(chunk) {
		return nil, fmt.Errorf("OSV batch returned %d results for %d queries", len(resp.Results), len(chunk))
	}
	vulns := make([][]Vuln, len(resp.Results))
	for i, r := range resp.Results {
		vulns[i] = r.Vulns
	}
	return vulns, nil
}
