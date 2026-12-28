# bailey shell integration for zsh.
#
#     eval "$(bailey hook zsh)"
#
# This cannot confine the shell you are in. Landlock restricts a process for its
# lifetime, and this one already exists with the authority it was given. What it
# does is say when a project has a policy or an environment, and start a confined
# shell in it.

if [[ -o interactive ]]; then
    __bailey_hook() {
        local code=$?
        __bailey_hook_arrive
        return $code
    }

    __bailey_hook_arrive() {
        emulate -L zsh
        # This runs for every prompt; the notice is about arriving somewhere.
        [[ "${BAILEY_HOOK-}" == off || "$PWD" == "${__bailey_hook_last-}" ]] && return
        typeset -g __bailey_hook_last="$PWD"

        local line state project words message reply
        local -a within
        for project in "${__bailey_hook_entered[@]}"; do
            [[ "${PWD:A}/" == "$project/"* ]] && within+=("$project")
        done
        __bailey_hook_entered=("${within[@]}")

        line="$(command bailey hook status --porcelain 2>/dev/null)"
        local -a fields=("${(@ps:\t:)line}")
        state="$fields[1]" project="$fields[2]" words="$fields[3]" message="$fields[4]"
        [[ "$project" == "${__bailey_hook_project-}" ]] && return
        typeset -g __bailey_hook_project="$project"
        [[ -n "$message" ]] || return

        print -r -- "$message" >&2
        [[ "$state" == ready && -t 0 && -t 1 ]] || return

        case "${__bailey_hook_mode-}" in
            ask)
                # Asked once per project: a question re-asked every time you walk
                # past it is answered without being read.
                (( ${__bailey_hook_declined[(Ie)$project]} )) && return
                read -r -k 1 "reply?bailey: enter a confined shell here? [y/N] " </dev/tty
                print >&2
                if [[ "$reply" != [yY] ]]; then
                    __bailey_hook_declined+=("$project")
                    return
                fi
                ;;
            enter)
                (( ${__bailey_hook_entered[(Ie)$project]} )) && return
                __bailey_hook_entered+=("$project")
                print -r -- "bailey: entering it; \`exit\` leads back here" >&2
                ;;
            *) return ;;
        esac
        command bailey ${(s: :)words}
    }

    __bailey_hook_install() {
        emulate -L zsh
        typeset -ga __bailey_hook_declined __bailey_hook_entered precmd_functions
        (( ${precmd_functions[(Ie)__bailey_hook]} )) ||
            precmd_functions=(__bailey_hook $precmd_functions)
    }
    __bailey_hook_install
    unfunction __bailey_hook_install
fi
