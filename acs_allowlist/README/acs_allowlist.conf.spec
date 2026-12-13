[settings]
acs_base_url = <string>
* Base URL of the Splunk Cloud Admin Config Service.
* Default: https://admin.splunk.com

stack = <string>
* Splunk Cloud stack name as used in ACS URLs (https://<stack>.splunkcloud.com).
* When empty the app tries to derive it from the search head hostname.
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
