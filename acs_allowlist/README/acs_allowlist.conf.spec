[settings]
acs_base_url = <string>
* Base URL of the Splunk Cloud Admin Config Service.
* Default: https://admin.splunk.com

stack = <string>
* Stack name as used in ACS URLs (https://admin.splunk.com/<stack>/adminconfig/v2/...).
* Letters, digits, hyphens and dots, for example sh-i-0fac111xxx742d92c.tenant1.
* When empty the app reads "host" from /services/server/info/server-info and
  removes the trailing .splunkcloud.com (or .splunkcloudgc.com).
* Default: empty

token_ttl = <string>
* expires_on value for the ephemeral per-user token, for example +5m.
* Default: +5m

timeout = <number>
* Timeout in seconds for ACS HTTP calls.
* Default: 15

features = <comma separated list>
* ACS IP allow list features queried by "| acsallowlist feature=all".
* Default: acs,search-api,hec,s2s,search-ui,idm-ui,idm-api
