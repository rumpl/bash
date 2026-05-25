/* governance.h -- policy layer for allowing/denying commands and flags. */

/* Copyright (C) 2025

   This file is part of GNU Bash, the Bourne Again SHell.

   Bash is free software: you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   Bash is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with Bash.  If not, see <http://www.gnu.org/licenses/>.
*/

#if !defined (_GOVERNANCE_H_)
#define _GOVERNANCE_H_

#include "command.h"

/* Result of policy check. */
#define GOVERNANCE_ALLOW 0
#define GOVERNANCE_DENY  1

/* Load the policy file (idempotent; safe to call multiple times).
   Search order:
     1. $BASH_POLICY environment variable (path)
     2. ~/.bash.policy
     3. /etc/bash.policy
   If none exist, the default policy is "allow". */
extern void governance_init (void);

/* Force a reload of the policy file. */
extern void governance_reload (void);

/* Check whether the given argv (NULL-terminated) is allowed to run.
   Returns GOVERNANCE_ALLOW or GOVERNANCE_DENY.
   On deny, a message is printed to stderr unless quiet is non-zero. */
extern int governance_check (char **argv, int quiet);

/* Convenience: check a WORD_LIST (bash's expanded argument list).
   Returns GOVERNANCE_ALLOW or GOVERNANCE_DENY. */
extern int governance_check_words (WORD_LIST *words, int quiet);

#endif /* _GOVERNANCE_H_ */
