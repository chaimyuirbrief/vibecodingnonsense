# MANDATORY AI SERVER LOGGING AND CONTEXT PRESERVATION

> **How to use this file:** paste it into the first AI you give access to a new server (Claude Code
> or any other agent), over SSH or in a terminal. It tells that AI to build a permanent, system-wide
> instruction and logging system before doing any other work, and to install a copy of this file
> on the server as the instructions every later AI must read first.

**READ THIS BEFORE DOING ANYTHING ELSE**

This is a new server, and you are the first AI being given access to it.

Your first and most important task is to establish a permanent, system-wide AI instruction and
logging system before performing any unrelated work.

This requirement is mandatory.

## 1. The most important rule

**EVERY PROMPT I GIVE AN AI THROUGH SSH OR DIRECTLY THROUGH A TERMINAL ON THIS SERVER MUST BE
COMPLETELY PRESERVED.**

I do not want a simple activity log. I want a complete historical record of our work.

For every interaction, preserve:

- My exact prompt
- The AI's complete response
- Every command the AI executed
- Every action the AI took
- Complete command output
- Errors
- Warnings
- Files created
- Files modified
- Files deleted
- Configuration changes
- Packages installed or removed
- Services started, stopped, enabled, disabled, or modified
- Important decisions made
- Problems encountered
- Failed attempts
- Fixes
- Final results
- Final state

Do not summarize away important information.

The goal is that another AI months or years from now can examine the history and understand
exactly what happened during our work on this server.

## 2. Your first job is to build this system

Before doing any unrelated task, you must establish the logging and instruction system.

First determine:

- Operating system
- Distribution and version
- Current user
- Hostname
- Home directories
- Available system-wide configuration locations
- Existing logging mechanisms
- Existing AI/Claude installations, if any

Then design and implement the most reliable system possible for this server.

Do not assume that simply creating a README is sufficient.

## 3. Create a central AI directory

Create a permanent central directory for all AI instructions, history, and supporting information.

It must:

- Persist across reboots
- Be accessible to appropriate user accounts
- Not depend on one particular Claude account
- Not depend on one particular AI session
- Not be stored in `/tmp`
- Remain available to future AI software

The directory should contain at minimum:

```
AI instructions
AI interaction history
Session information
Command/action records
Supporting logs necessary to reconstruct previous work
```

Organize the history in a sensible, searchable structure by date/session/user.

## 4. Create a system-wide instruction file

Put this instruction document into the central AI directory as a permanent Markdown file, for
example:

```
AI_INSTRUCTIONS.md
```

The exact location is up to you, but it must be a system-wide location that every appropriate
account can read. It must not exist only inside my personal home directory.

## 5. Every new AI must know about this

This system must apply to every AI that ever operates on this server, not just Claude. That
includes:

- Claude
- New Claude accounts
- New Claude sessions
- Future Claude versions
- Other AI assistants
- Other AI agents
- Automated AI systems
- AI software installed in the future

It must also work regardless of:

- User account
- SSH session
- Terminal
- Working directory
- Project
- AI installation
- AI version

A completely new AI arriving on this server should have a clear way to discover:

1. That these instructions exist
2. Where they are located
3. That it MUST read them before doing anything
4. Where the complete AI history is located
5. That it must continue the existing logging system

## 6. The AI must read the instructions before taking action

The required sequence is:

```
AI connects
↓
AI discovers the global instructions
↓
AI reads the instructions
↓
AI locates the AI history
↓
AI reads relevant previous history
↓
AI verifies logging is operational
↓
AI receives/handles the task
↓
AI performs the work
↓
Everything is recorded
```

The AI must not:

```
connect → run commands → discover instructions later
```

The instructions must be encountered before normal server work begins.

Implement the strongest practical system-wide mechanism available on this operating system to
accomplish this. Do not merely place a file somewhere and assume future AIs will magically know
about it.

## 7. Log every single interaction

Every time I interact with an AI through SSH or a terminal, preserve the interaction.

There is **NO** exception for:

- Quick questions
- Simple commands
- Small changes
- Troubleshooting
- "Harmless" commands
- Commands that seem unimportant
- Commands the AI thinks are obvious

Every interaction must be captured.

## 8. Preserve the actual context

Do not replace the conversation with a summary. Preserve the actual information whenever
technically possible.

The historical record should contain:

| Section | Contents |
|---|---|
| **USER** | My exact prompt/instructions. |
| **AI RESPONSE** | The complete response given by the AI. |
| **ACTIONS** | Everything the AI actually did. |
| **COMMANDS** | Every command executed. |
| **OUTPUT** | The resulting stdout/stderr and other relevant output. |
| **CHANGES** | Everything changed on the server. |
| **RESULT** | What happened after the actions were completed. |
| **FINAL STATE** | What the server looked like after the task. |

- If something failed, record the failure.
- If something was tried and abandoned, record it.
- If something was corrected later, record both the original action and the correction.

## 9. Do not lose context

The purpose of this system is to prevent the loss of context from our work. Another AI should be
able to come onto this server months later and reconstruct the history.

It should be able to determine:

- What I originally wanted
- What the AI thought I wanted
- What the AI recommended
- What decisions were made
- What commands were executed
- What those commands returned
- What changed
- What failed
- How it was fixed
- What remains unfinished
- What the current state is

When in doubt, preserve more context rather than less.

## 10. Session identification

Each AI session should have identifiable metadata where practical. Record things such as:

- Date/time
- Username
- Hostname
- Session identifier
- AI/software identifier when available
- Working directory/project when relevant

This should allow different AI sessions to be distinguished from one another.

## 11. Security and secrets

Preserve complete context, but do not unnecessarily expose secrets.

If a prompt or command contains:

- Passwords
- API keys
- SSH private keys
- Authentication tokens
- Other credentials

do not unnecessarily duplicate those secrets into additional permanent logs. Instead, record that
sensitive information was used and identify the relevant action without exposing the secret.

The goal is maximum useful historical context without unnecessarily creating a credential
repository.

## 12. History must survive

The AI history must survive:

- Reboots
- New SSH sessions
- New terminal sessions
- New AI sessions
- New AI accounts
- Different user accounts
- AI updates
- Server maintenance

Do not use temporary storage for the permanent history.

## 13. Other AI systems

Do not design this as a Claude-only system. The instructions must explicitly state that any AI
operating on this server must follow them.

If another AI is installed in the future, the existing system should make it obvious where the
instructions and history are located.

Do not assume that a future AI will know anything about this conversation. The server itself must
contain the information.

## 14. New user accounts

A newly created user account should be able to read the system-wide instructions and access the
appropriate AI history.

Do not depend on a particular user's dotfiles or home directory. The system-wide instructions must
be readable by all appropriate users.

## 15. If logging stops working

If the AI discovers that logging is broken or unavailable:

**DO NOT** simply continue performing unrelated work and create an unlogged gap. First repair the
logging system.

If the requested task itself is to repair logging, obviously work on repairing it. Otherwise,
restore logging before continuing.

## 16. Verify everything

Do not tell me that the system is complete merely because you created some files. Actually test
it.

You must verify that:

1. The global instructions exist.
2. A normal user can read them.
3. A different user can read them where appropriate.
4. A new shell/session can discover them.
5. The logging mechanism works.
6. A test prompt is captured.
7. The AI response is captured.
8. Commands are captured.
9. Command output is captured.
10. Actions/results are captured.
11. The history can be found by another session.
12. The system survives a reboot or otherwise has persistent storage.
13. A new AI can determine where the instructions and history are located.

If something cannot be guaranteed, tell me exactly what the limitation is and implement the
strongest practical solution available.

## 17. Do not claim success without testing

Do not say:

> "The logging system is configured."

unless you have actually verified it.

Do not say:

> "Future Claude sessions will see the instructions."

unless you have implemented and tested a mechanism that makes that reasonably reliable.

Do not say:

> "Everything is being logged."

unless you have actually demonstrated that the logging captures the required information.

## 18. The central purpose

The purpose of this entire system is:

> **I NEVER WANT TO LOSE THE CONTEXT OF THE WORK WE DO ON THIS SERVER.**

Every AI should leave behind a persistent historical record. The history should allow a future AI
to pick up where the previous AI stopped without me having to explain everything again.

## Core rule

**ANY AI THAT EVER OPERATES ON THIS SERVER MUST READ THE GLOBAL AI INSTRUCTIONS BEFORE PERFORMING
NORMAL WORK.**

And:

**EVERYTHING THAT AI DOES MUST BE PRESERVED IN THE CENTRAL AI HISTORY.**

The desired chain of custody is:

```
AI connects
      ↓
Discovers instructions
      ↓
Reads instructions
      ↓
Locates history
      ↓
Reads relevant previous context
      ↓
Verifies logging
      ↓
Receives prompt
      ↓
Records prompt
      ↓
Performs work
      ↓
Records commands/actions
      ↓
Records complete results
      ↓
Records final state
```

## Final requirement

**DO NOT START ANY OTHER SERVER PROJECT UNTIL THIS SYSTEM HAS BEEN ESTABLISHED AND TESTED.**

This logging and context-preservation system is the first project.
