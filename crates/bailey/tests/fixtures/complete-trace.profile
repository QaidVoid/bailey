# Directories, where many files under one were used: a grant per file
# is unreadable, and these are hierarchies. Narrow any that are wider
# than you want.
[filesystem]
read = ["/opt/app/share", "/srv/app/config.toml"]
write = ["/var/tmp/app/out.log"]
execute = ["/opt/tool/bin/run"]

[network]
egress = "allow"
egress_allow = [{ host = "*", port = 443 }]
bind_ports = [8080]

# Where the programs this ran were found. Without this they are not
# on PATH inside the sandbox, and a `#!/usr/bin/env` line finds
# nothing. The rest of the environment is never generated.
[env]
set = { PATH = "/opt/tool/bin:/usr/local/bin:/usr/bin:/bin" }
# Resource limits, suggested from this run: one run is one sample, and a
# larger input routinely needs more. The rule is twice each measured
# peak, floored at 64 MiB of memory and 32 tasks. Uncomment to apply.
#   memory peak: 300 MiB
#   tasks peak: 40
#[resources]
#memory = "600MiB"
#pids_max = 80
