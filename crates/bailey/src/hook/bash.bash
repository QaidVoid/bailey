# bailey shell integration for bash.
#
#     eval "$(bailey hook bash)"
#
# This cannot confine the shell you are in. Landlock restricts a process for its
# lifetime, and this one already exists with the authority it was given. What it
# does is say when a project has a policy or an environment, and start a confined
# shell in it.

if [[ $- == *i* ]]; then
    __bailey_hook() {
        local code=$?
        __bailey_hook_arrive || :
        # With `set -e` a status that is handed on would end the shell.
        [[ $- == *e* ]] || return "$code"
    }

    __bailey_hook_arrive() {
        # This runs for every prompt; the notice is about arriving somewhere.
        [[ "${BAILEY_HOOK-}" == off || "$PWD" == "${__bailey_hook_last-}" ]] && return
        __bailey_hook_last="$PWD"

        local IFS=' ' here state project words message reply
        local -a within=()
        here="$(pwd -P)"
        for project in "${__bailey_hook_entered[@]}"; do
            [[ "$here/" == "$project/"* ]] && within+=("$project")
        done
        __bailey_hook_entered=("${within[@]}")
        IFS=$'\t' read -r state project words message \
            < <(command bailey hook status --porcelain 2>/dev/null)
        [[ "$project" == "${__bailey_hook_project-}" ]] && return
        __bailey_hook_project="$project"
        [[ -n "$message" ]] || return

        printf '%s\n' "$message" >&2
        [[ "$state" == ready && -t 0 && -t 1 ]] || return

        case "${__bailey_hook_mode-}" in
            ask)
                # Asked once per project: a question re-asked every time you walk
                # past it is answered without being read.
                case "${__bailey_hook_declined-}" in
                    *$'\t'"$project"$'\t'*) return ;;
                esac
                read -r -n 1 -p "bailey: enter a confined shell here? [y/N] " reply </dev/tty
                printf '\n' >&2
                if [[ "$reply" != [yY] ]]; then
                    __bailey_hook_declined+=$'\t'"$project"$'\t'
                    return
                fi
                ;;
            enter)
                for here in "${__bailey_hook_entered[@]}"; do
                    [[ "$here" == "$project" ]] && return
                done
                __bailey_hook_entered+=("$project")
                printf '%s\n' "bailey: entering it; \`exit\` leads back here" >&2
                ;;
            *) return ;;
        esac
        # The command is one or more plain words, which bailey chose.
        # shellcheck disable=SC2086
        command bailey $words
    }

    __bailey_hook_entered=()
    case "${PROMPT_COMMAND-}" in
        *__bailey_hook*) ;;
        *) PROMPT_COMMAND="__bailey_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
    esac
fi
