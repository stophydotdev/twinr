# Gets through bot walls, page by page

Rounds passed and the most common failure (status and verdict) for each client. "Wall seen in headers" counts the answers carrying the vendor's cookie or header; a wall that lets a client through often sets none. The summary and method are in [results.md](results.md).

| Page | Wall | Wall seen in headers | twinr | twinr-python | curl_cffi | wreq-python | primp | twinr-node | wreq-js | leyline-http | chrome | chrome after JS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| glassdoor.com | Cloudflare | 30/30 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 2/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) |
| manta.com | Cloudflare | 22/30 | 3/3 | 3/3 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 2/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (200 walled) | 0/3 (200 walled) |
| bunnings.com.au | Cloudflare | 30/30 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) |
| crunchbase.com | Cloudflare | 30/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| lowes.com | Akamai | 15/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| bestbuy.com | Akamai | 30/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| argos.co.uk | Akamai | 30/30 | 3/3 | 3/3 | 2/3 (200 walled) | 0/3 (200 walled) | 3/3 | 3/3 | 2/3 (200 walled) | 1/3 (200 walled) | 3/3 | 3/3 |
| macys.com | Akamai | 15/30 | 3/3 | 3/3 | 3/3 | 0/3 (403 walled) | 0/3 (403 walled) | 3/3 | 0/3 (403 walled) | 0/3 (200 walled) | 3/3 | 3/3 |
| etsy.com | DataDome | 30/30 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) |
| leboncoin.fr | DataDome | 30/30 | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 0/3 (403 walled) | 1/3 (403 walled) | 1/3 (403 walled) |
| reuters.com | DataDome | 30/30 | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) | 0/3 (401 walled) |
| tripadvisor.com | DataDome | 30/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| fiverr.com | HUMAN | 30/30 | 3/3 | 3/3 | 0/3 (403 walled) | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wayfair.com | HUMAN | 30/30 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| priceline.com | HUMAN | 30/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| hyatt.com | Kasada | 30/30 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| realestate.com.au | Kasada | 30/30 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| realcommercial.com.au | Kasada | 30/30 | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) | 0/3 (429 walled) |
| prudential.com | Imperva | 30/30 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| davidjones.com | Imperva | 30/30 | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (403 walled) |
| harveynorman.com.au | Imperva | 30/30 | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) | 0/3 (200 walled) |
| imdb.com | AWS WAF | 30/30 | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (405 walled) |
| binance.com | AWS WAF | 27/30 | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 0/3 (202 walled) | 3/3 |
| officeworks.com.au | AWS WAF | 30/30 | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) | 0/3 (405 walled) |
| en.wikipedia.org/wiki/Main_Page | no wall (control) | control | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| kernel.org | no wall (control) | control | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| debian.org | no wall (control) | control | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |

What each blocked page answered: its status, the wall rule that fired, the kind of challenge and the vendor's headers, from the answers of every client.

| Page | Wall | Status, rule and challenge, × answers | Vendor headers |
|---|---|---|---|
| glassdoor.com | Cloudflare | 403 cf-mitigated: Cloudflare managed challenge ×28 | cf-mitigated, set-cookie __cf_bm |
| manta.com | Cloudflare | 403 cf-mitigated: Cloudflare managed challenge ×16; 200 cf-mitigated: Cloudflare managed challenge ×6 | cf-mitigated, set-cookie __cf_bm |
| bunnings.com.au | Cloudflare | 403 cf-mitigated: Cloudflare managed challenge ×30 | cf-mitigated, set-cookie __cf_bm |
| argos.co.uk | Akamai | 200 sec-if-cpt-container: sec-if-cpt-container ×7 | set-cookie _abck, set-cookie ak_bmsc, set-cookie bm_sz |
| macys.com | Akamai | 403 akamaighost-denied: access denied - macy's ×9; 200 sec-if-cpt-container: sec-if-cpt-container ×3 | set-cookie _abck, set-cookie ak_bmsc, set-cookie bm_sz |
| etsy.com | DataDome | 403 captcha-delivery: DataDome captcha ×30 | set-cookie datadome, x-datadome, x-dd-b |
| leboncoin.fr | DataDome | 403 captcha-delivery: DataDome captcha ×28 | set-cookie datadome, x-datadome, x-dd-b |
| reuters.com | DataDome | 401 captcha-delivery: DataDome captcha ×30 | set-cookie datadome, x-datadome, x-dd-b |
| fiverr.com | HUMAN | 403 px-captcha: it needs a human touch ×3 | set-cookie _pxhd |
| wayfair.com | HUMAN | 429 px-cookie-block-page: access to this page has been denied ×27; 429 px-captcha: access to this page has been denied ×3 | set-cookie _pxhd |
| hyatt.com | Kasada | 429 x-kpsdk: x-kpsdk ×30 | x-kpsdk-ct, x-kpsdk-r |
| realestate.com.au | Kasada | 429 x-kpsdk: x-kpsdk ×30 | set-cookie kp_uidz, set-cookie kp_uidz-ssn, x-kpsdk-ct, x-kpsdk-r |
| realcommercial.com.au | Kasada | 429 x-kpsdk: x-kpsdk ×30 | set-cookie kp_uidz, set-cookie kp_uidz-ssn, x-kpsdk-ct, x-kpsdk-r |
| davidjones.com | Imperva | 200 pardon-our-interruption: pardon our interruption ×27; 403 incident-id: incident-id ×3 | set-cookie incap_ses_612_1686039, set-cookie visid_incap_1686039, x-iinfo |
| harveynorman.com.au | Imperva | 200 pardon-our-interruption: pardon our interruption ×27; 200 incident-id: incident-id ×3 | set-cookie incap_ses_649_39856, set-cookie visid_incap_39856, x-iinfo |
| imdb.com | AWS WAF | 202 x-amzn-waf-action: AWS WAF challenge ×27; 405 x-amzn-waf-action: AWS WAF captcha ×3 | x-amzn-waf-action |
| binance.com | AWS WAF | 202 x-amzn-waf-action: AWS WAF challenge ×27 | x-amzn-waf-action |
| officeworks.com.au | AWS WAF | 405 x-amzn-waf-action: AWS WAF captcha ×30 | x-amzn-waf-action |
