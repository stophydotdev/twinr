# Gets through bot walls, page by page

Rounds passed and the most common failure (status and verdict) for each client. "Wall seen in headers" counts the answers carrying the vendor's cookie or header; a wall that lets a client through often sets none. The summary and method are in [results.md](results.md).

| Page | Wall | Wall seen in headers | twinr | twinr-python | curl_cffi | wreq-python | primp | twinr-node | wreq-js | leyline-http |
|---|---|---|---|---|---|---|---|---|---|---|
| glassdoor.com | Cloudflare | 24/24 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 2/3 (403 walled) | 0/3 (403 walled) |
| manta.com | Cloudflare | 15/24 | 3/3 | 3/3 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 3/3 | 0/3 (403 walled) | 0/3 (403 walled) |
| bunnings.com.au | Cloudflare | 24/24 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) |
| crunchbase.com | Cloudflare | 24/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| lowes.com | Akamai | 15/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| bestbuy.com | Akamai | 24/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| argos.co.uk | Akamai | 24/24 | 3/3 | 3/3 | 3/3 | 1/3 (200 walled) | 3/3 | 3/3 | 0/3 (200 walled) | 2/3 (200 walled) |
| macys.com | Akamai | 15/24 | 3/3 | 3/3 | 3/3 | 0/3 (403 walled) | 0/3 (403 walled) | 3/3 | 0/3 (403 walled) | 0/3 (200 walled) |
| etsy.com | DataDome | 24/24 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) |
| leboncoin.fr | DataDome | 24/24 | 1/3 (403 walled) | 1/3 (403 walled) | 0/3 (403 walled) | 2/3 (403 walled) | 1/3 (403 walled) | 1/3 (403 walled) | 1/3 (403 walled) | 0/3 (403 walled) |
| reuters.com | DataDome | 24/24 | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) |
| tripadvisor.com | DataDome | 24/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| fiverr.com | HUMAN | 24/24 | 3/3 | 3/3 | 0/3 (403 walled) | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wayfair.com | HUMAN | 24/24 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| priceline.com | HUMAN | 24/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| hyatt.com | Kasada | 24/24 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| realestate.com.au | Kasada | 24/24 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| realcommercial.com.au | Kasada | 24/24 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| prudential.com | Imperva | 24/24 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| davidjones.com | Imperva | 24/24 | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) |
| harveynorman.com.au | Imperva | 24/24 | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) |
| imdb.com | AWS WAF | 24/24 | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) |
| binance.com | AWS WAF | 24/24 | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) |
| officeworks.com.au | AWS WAF | 24/24 | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) |
| gnu.org | no wall (control) | control | 2/3 (error) | 2/3 (error) | 2/3 (error) | 2/3 (error) | 2/3 (error) | 2/3 (error) | 2/3 (error) | 2/3 (error) |
| kernel.org | no wall (control) | control | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| debian.org | no wall (control) | control | 3/3 | 3/3 | 3/3 | 2/3 (error) | 3/3 | 3/3 | 3/3 | 3/3 |
