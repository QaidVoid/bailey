# bailey shell integration for fish.
#
#     bailey hook fish | source
#
# This cannot confine the shell you are in. Landlock restricts a process for its
# lifetime, and this one already exists with the authority it was given. What it
# does is say when a project has a policy or an environment, and start a confined
# shell in it.

if status is-interactive
    function __bailey_hook --on-event fish_prompt -d "notice a project's bailey policy"
        # This runs for every prompt; the notice is about arriving somewhere.
        if test "$BAILEY_HOOK" = off; or test "$PWD" = "$__bailey_hook_last"
            return
        end
        set -g __bailey_hook_last $PWD

        set -l here (pwd -P | string collect)/
        set -l within
        for entered in $__bailey_hook_entered
            set -l beneath (string sub -l (string length -- $entered/) -- $here)
            if test "$beneath" = "$entered/"
                set -a within $entered
            end
        end
        set -g __bailey_hook_entered $within

        set -l fields (command bailey hook status --porcelain 2>/dev/null | string split \t)
        set -l project "$fields[2]"
        if test "$project" = "$__bailey_hook_project"
            return
        end
        set -g __bailey_hook_project $project
        set -l message "$fields[4]"
        test -n "$message"; or return

        printf '%s\n' $message >&2
        if test "$fields[1]" != ready; or not isatty stdin; or not isatty stdout
            return
        end

        switch "$__bailey_hook_mode"
            case ask
                # Asked once per project: a question re-asked every time you walk
                # past it is answered without being read.
                if contains -- $project $__bailey_hook_declined
                    return
                end
                read -P "bailey: enter a confined shell here? [y/N] " -l reply
                if test "$reply" != y -a "$reply" != Y
                    set -g __bailey_hook_declined $__bailey_hook_declined $project
                    return
                end
            case enter
                if contains -- $project $__bailey_hook_entered
                    return
                end
                set -ga __bailey_hook_entered $project
                printf '%s\n' "bailey: entering it; `exit` leads back here" >&2
            case '*'
                return
        end
        # Around a prompt the terminal has the modes that fish edits a line in.
        set -l modes (stty -g)
        stty sane
        command bailey (string split ' ' -- $fields[3])
        stty $modes
    end
end
