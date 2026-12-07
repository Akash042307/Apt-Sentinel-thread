# Zeek site policy enabling JSON logs for conn, dns, http, ssl, and notice
@load base/frameworks/notice
@load policy/protocols/conn/known-hosts
@load policy/protocols/dns/detect-external-names
@load policy/protocols/ssl/validate-certs
redef LogAscii::use_json = T;
