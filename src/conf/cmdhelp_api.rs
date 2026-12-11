//! `xray api` 及其子命令的帮助文本（真值取自官方二进制 `xray help api <cmd>`）。
const A_ADI: &str = r##"usage: xray api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...

Add inbounds to Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api adi --server=127.0.0.1:8080 c1.json c2.json
"##;

const A_ADO: &str = r##"usage: xray api ado [--server=127.0.0.1:8080] <c1.json> [c2.json]...

Add outbounds to Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api ado --server=127.0.0.1:8080 c1.json c2.json
"##;

const A_ADRULES: &str = r##"usage: xray api adrules [--server=127.0.0.1:8080] <c1.json> [c2.json]...

Add routing rules to Xray.

Arguments:
	<c1.json> [c2.json]...
		The configs with the rules to be added. Must be in the xray config format and must have the "routing" field

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout seconds to call API. Default 3

	-append
		Append to the existing configuration instead of replacing it. Default false

Example:

	xray api adrules --server=127.0.0.1:8080 c1.json c2.json
"##;

const A_ADU: &str = r##"usage: xray api adu [--server=127.0.0.1:8080] <c1.json> [c2.json]...

Add users to inbounds.
Arguments:
	-s, -server
		The API server address. Default 127.0.0.1:8080
	-t, -timeout
		Timeout seconds to call API. Default 3
Example:
    xray api adu --server=127.0.0.1:8080  c1.json c2.json
"##;

const A_API: &str = r##"xray api provides tools to manipulate Xray via its API.

Usage:

	xray api <command> [arguments]

The commands are:

	restartlogger          Restart the logger
	stats                  Retrieve statistics
	statsquery             Query statistics
	statssys               Retrieve system statistics
	bi                     Retrieve balancer information
	bo                     Override balancer
	adi                    Add inbounds
	ado                    Add outbounds
	rmi                    Remove inbounds
	rmo                    Remove outbounds
	lsi                    List inbounds
	lso                    List outbounds
	adu                    Add users to inbounds
	rmu                    Remove users from inbounds
	inbounduser            Retrieve inbound user(s)
	inboundusercount       Retrieve inbound user count
	adrules                Add routing rules
	rmrules                Remove routing rules by ruleTag
	lsrules                List routing rules
	sib                    Block connections by source IP
	statsonline            Retrieve the online session count for a user
	statsonlineiplist      Retrieve a user's online IP addresses and access times
	statsgetallonlineusers Retrieve array of all online users

Use "xray help api <command>" for more information about a command.
"##;

const A_BI: &str = r##"usage: xray api bi [--server=127.0.0.1:8080] [balancer]...

Retrieve information of specified balancers, including health, strategy and selecting.
If no balancer tag specified, information for all balancers is returned.

> Ensure that "RoutingService" is enabled under "config.api.services" in the server configuration.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

    xray api bi --server=127.0.0.1:8080 balancer1 balancer2
"##;

const A_BO: &str = r##"usage: xray api bo [--server=127.0.0.1:8080] <-b balancer> outboundTag <-r>

Override the selection target of a balancer.

> Ensure that the "RoutingService" is properly configured under "config.api.services" in the server configuration.

Once the balancer's selection is overridden:

- The balancer's selection result will always be outboundTag

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-r, -remove
		Remove the existing override.

Example:

    xray api bo --server=127.0.0.1:8080 -b balancer tag
    xray api bo --server=127.0.0.1:8080 -b balancer -r
"##;

const A_INBOUNDUSER: &str = r##"usage: xray api inbounduser [--server=127.0.0.1:8080] -tag=tag [-email=email]

Get User info from an inbound.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-tag
	    Inbound tag

	-email
		The user's email address. If not provided, all users will be retrieved.

Example:

	xray api inbounduser --server=127.0.0.1:8080 -tag="tag name"
	xray api inbounduser --server=127.0.0.1:8080 -tag="tag name" -email="xray@love.com"
"##;

const A_INBOUNDUSERCOUNT: &str = r##"usage: xray api inboundusercount [--server=127.0.0.1:8080] -tag=tag

Retrieve the user count for a specified inbound tag.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-tag
		Inbound tag

Example:

	xray api inboundusercount --server=127.0.0.1:8080 -tag="tag name"
"##;

const A_LSI: &str = r##"usage: xray api lsi [--server=127.0.0.1:8080] [--isOnlyTags=true]

List inbounds in Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api lsi --server=127.0.0.1:8080
"##;

const A_LSO: &str = r##"usage: xray api lso [--server=127.0.0.1:8080]

List outbounds in Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api lso --server=127.0.0.1:8080
"##;

const A_LSRULES: &str = r##"usage: xray api lsrules [--server=127.0.0.1:8080]

List routing rules in Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api lsrules --server=127.0.0.1:8080
"##;

const A_RESTARTLOGGER: &str = r##"usage: xray api restartlogger [--server=127.0.0.1:8080]

Restart the logger of Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api restartlogger --server=127.0.0.1:8080
"##;

const A_RMI: &str = r##"usage: xray api rmi [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...

Remove inbounds from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api rmi --server=127.0.0.1:8080 c1.json "tag name"
"##;

const A_RMO: &str = r##"usage: xray api rmo [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...

Remove outbounds from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api rmo --server=127.0.0.1:8080 c1.json "tag name"
"##;

const A_RMRULES: &str = r##"usage: xray api rmrules [--server=127.0.0.1:8080] [ruleTag]...

Remove routing rules by ruleTag from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api rmrules --server=127.0.0.1:8080 ruleTag1 ruleTag2
"##;

const A_RMU: &str = r##"usage: xray api rmu [--server=127.0.0.1:8080] -tag=tag <email1> [email2]...

Remove users from inbounds.
Arguments:
	-s, -server
		The API server address. Default 127.0.0.1:8080
	-t, -timeout
		Timeout seconds to call API. Default 3
	-tag
		Inbound tag
Example:
    xray api rmu --server=127.0.0.1:8080 -tag="vless-in" "xray@love.com" ...
"##;

const A_SIB: &str = r##"usage: xray api sib [--server=127.0.0.1:8080] -outbound=blocked -inbound=socks 1.2.3.4

Block connections by source IP address.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-outbound
		Specifies the outbound tag.

	-inbound
		Specifies the inbound tag.

	-ruletag
		The ruleTag. Default sourceIpBlock

	-reset
		remove ruletag and apply new source IPs. Default false

Example:

	xray api sib --server=127.0.0.1:8080 -outbound=blocked -inbound=socks 1.2.3.4
	xray api sib --server=127.0.0.1:8080 -outbound=blocked -inbound=socks 1.2.3.4 -reset
"##;

const A_STATS: &str = r##"usage: xray api stats [--server=127.0.0.1:8080] [-name '']

Retrieve the statistics from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-name
		Name of the counter.

	-reset
		Reset the counter after fetching their values. Default false

Example:

	xray api stats --server=127.0.0.1:8080 -name "inbound>>>statin>>>traffic>>>downlink"
"##;

const A_STATSGETALLONLINEUSERS: &str = r##"usage: xray api statsgetallonlineusers [--server=127.0.0.1:8080]

Retrieve array of all online users.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api statsgetallonlineusers --server=127.0.0.1:8080"
"##;

const A_STATSONLINE: &str = r##"usage: xray api statsonline [--server=127.0.0.1:8080] [-email '']

Retrieve the current number of active sessions for a user from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-email
		The user's email address.

Example:

	xray api statsonline --server=127.0.0.1:8080 -email "xray@love.com"
"##;

const A_STATSONLINEIPLIST: &str = r##"usage: xray api statsonlineiplist [--server=127.0.0.1:8080] [-email '' | -all [-include-traffic] [-reset]]

Retrieve the online IP addresses and corresponding access timestamps for a user from Xray.
Use -all to retrieve all online users with their IPs and timestamps.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-email
		The user's email address.

	-all
		Retrieve all online users with their IPs and timestamps.

	-include-traffic
		Include traffic statistics when using -all.

	-reset
		Reset traffic counters after fetching. Only with -all and -include-traffic.

Example:

	xray api statsonlineiplist --server=127.0.0.1:8080 -email "xray@love.com"
	xray api statsonlineiplist --server=127.0.0.1:8080 -all
	xray api statsonlineiplist --server=127.0.0.1:8080 -all -include-traffic
"##;

const A_STATSQUERY: &str = r##"usage: xray api statsquery [--server=127.0.0.1:8080] [-pattern '']

Query statistics from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

	-pattern
		Filter pattern for the statistics query.

	-reset
		Reset the counter after fetching their values. Default false

Example:

	xray api statsquery --server=127.0.0.1:8080 -pattern "counter_"
"##;

const A_STATSSYS: &str = r##"usage: xray api statssys [--server=127.0.0.1:8080]

Retrieve system statistics from Xray.

Arguments:

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for calling API. Default 3

Example:

	xray api statssys --server=127.0.0.1:8080
"##;

/// 返回 `xray api [<sub>]` 的帮助文本；未知子命令返回 `None`。
pub fn api_help(path: &[String]) -> Option<&'static str> {
    match path {
        [] => Some(A_API),
        [sub] => match sub.as_str() {
            "adi" => Some(A_ADI),
            "ado" => Some(A_ADO),
            "adrules" => Some(A_ADRULES),
            "adu" => Some(A_ADU),
            "bi" => Some(A_BI),
            "bo" => Some(A_BO),
            "inbounduser" => Some(A_INBOUNDUSER),
            "inboundusercount" => Some(A_INBOUNDUSERCOUNT),
            "lsi" => Some(A_LSI),
            "lso" => Some(A_LSO),
            "lsrules" => Some(A_LSRULES),
            "restartlogger" => Some(A_RESTARTLOGGER),
            "rmi" => Some(A_RMI),
            "rmo" => Some(A_RMO),
            "rmrules" => Some(A_RMRULES),
            "rmu" => Some(A_RMU),
            "sib" => Some(A_SIB),
            "stats" => Some(A_STATS),
            "statsgetallonlineusers" => Some(A_STATSGETALLONLINEUSERS),
            "statsonline" => Some(A_STATSONLINE),
            "statsonlineiplist" => Some(A_STATSONLINEIPLIST),
            "statsquery" => Some(A_STATSQUERY),
            "statssys" => Some(A_STATSSYS),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn api_help_root() {
        let text = api_help(&args(&[])).expect("api 根帮助应存在");
        assert!(!text.is_empty());
    }

    #[test]
    fn api_help_all_known_subcommands() {
        let subs = [
            "adi",
            "ado",
            "adrules",
            "adu",
            "bi",
            "bo",
            "inbounduser",
            "inboundusercount",
            "lsi",
            "lso",
            "lsrules",
            "restartlogger",
            "rmi",
            "rmo",
            "rmrules",
            "rmu",
            "sib",
            "stats",
            "statsgetallonlineusers",
            "statsonline",
            "statsonlineiplist",
            "statsquery",
            "statssys",
        ];
        for sub in subs {
            let text =
                api_help(&args(&[sub])).unwrap_or_else(|| panic!("缺少 api 子命令帮助：{sub}"));
            assert!(!text.is_empty(), "{sub} 帮助不应为空");
        }
    }

    #[test]
    fn api_help_unknown_and_extra_args() {
        assert!(api_help(&args(&["bogus"])).is_none());
        assert!(api_help(&args(&["stats", "extra"])).is_none());
        assert!(api_help(&args(&["", "stats"])).is_none());
    }
}
