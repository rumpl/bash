/* governance.c -- policy layer that allows or denies commands and flags
   based on a simple text config file.

   Copyright (C) 2025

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

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/types.h>

#include "bashansi.h"
#include "shell.h"
#include "command.h"
#include "governance.h"

/* ---------------------------------------------------------------------- */
/* Internal types                                                          */
/* ---------------------------------------------------------------------- */

#define POLICY_ALLOW 0
#define POLICY_DENY  1

typedef struct policy_rule
{
  int action;             /* POLICY_ALLOW or POLICY_DENY */
  char *command;          /* command name pattern, or "*" for any */
  char **flags;           /* NULL-terminated list of flag patterns,
                             or NULL meaning "any flags" */
  int lineno;
  struct policy_rule *next;
} policy_rule;

/* ---------------------------------------------------------------------- */
/* Module state                                                            */
/* ---------------------------------------------------------------------- */

static policy_rule *rules_head = NULL;
static int default_action = POLICY_ALLOW;
static int initialized = 0;
static char *policy_path = NULL;

/* ---------------------------------------------------------------------- */
/* Helpers                                                                 */
/* ---------------------------------------------------------------------- */

static void
policy_free_rule (policy_rule *r)
{
  int i;
  if (r == NULL)
    return;
  free (r->command);
  if (r->flags)
    {
      for (i = 0; r->flags[i] != NULL; i++)
        free (r->flags[i]);
      free (r->flags);
    }
  free (r);
}

static void
policy_free_all (void)
{
  policy_rule *r = rules_head;
  while (r != NULL)
    {
      policy_rule *next = r->next;
      policy_free_rule (r);
      r = next;
    }
  rules_head = NULL;
  default_action = POLICY_ALLOW;
}

/* Basename: strip directory components from a path. Returns a pointer
   into the argument; do not free. */
static const char *
policy_basename (const char *s)
{
  const char *slash;
  if (s == NULL)
    return "";
  slash = strrchr (s, '/');
  return slash ? slash + 1 : s;
}

/* fnmatch-style globbing limited to '*' and '?'. This avoids pulling in
   fnmatch.h at this layer so the governance module stays portable. */
static int
policy_glob_match (const char *pattern, const char *text)
{
  if (pattern == NULL || text == NULL)
    return 0;
  while (*pattern)
    {
      if (*pattern == '*')
        {
          while (*pattern == '*')
            pattern++;
          if (*pattern == '\0')
            return 1;
          while (*text)
            {
              if (policy_glob_match (pattern, text))
                return 1;
              text++;
            }
          return 0;
        }
      else if (*pattern == '?')
        {
          if (*text == '\0')
            return 0;
          pattern++;
          text++;
        }
      else
        {
          if (*pattern != *text)
            return 0;
          pattern++;
          text++;
        }
    }
  return *text == '\0';
}

/* Split a line by whitespace into a NULL-terminated vector. Caller frees
   the vector and each element. */
static char **
policy_split (const char *line, int *out_count)
{
  char **v = NULL;
  int cap = 0, n = 0;
  const char *p = line;

  while (*p)
    {
      const char *start;
      size_t len;
      char *tok;

      while (*p && isspace ((unsigned char) *p))
        p++;
      if (*p == '\0' || *p == '#')
        break;

      start = p;
      while (*p && !isspace ((unsigned char) *p))
        p++;
      len = (size_t) (p - start);

      tok = (char *) malloc (len + 1);
      if (tok == NULL)
        break;
      memcpy (tok, start, len);
      tok[len] = '\0';

      if (n + 1 >= cap)
        {
          int newcap = cap == 0 ? 8 : cap * 2;
          char **nv = (char **) realloc (v, sizeof (char *) * newcap);
          if (nv == NULL)
            {
              free (tok);
              break;
            }
          v = nv;
          cap = newcap;
        }
      v[n++] = tok;
    }

  if (v == NULL)
    {
      v = (char **) malloc (sizeof (char *));
      if (v != NULL)
        v[0] = NULL;
    }
  else
    {
      v[n] = NULL;
    }
  if (out_count)
    *out_count = n;
  return v;
}

static void
policy_free_split (char **v)
{
  int i;
  if (v == NULL)
    return;
  for (i = 0; v[i] != NULL; i++)
    free (v[i]);
  free (v);
}

/* ---------------------------------------------------------------------- */
/* Config file parsing                                                     */
/* ---------------------------------------------------------------------- */

static int
policy_action_from_word (const char *w)
{
  if (strcmp (w, "allow") == 0)
    return POLICY_ALLOW;
  if (strcmp (w, "deny") == 0)
    return POLICY_DENY;
  return -1;
}

static void
policy_parse_line (const char *line, int lineno, const char *path)
{
  int count = 0;
  char **toks = policy_split (line, &count);

  if (toks == NULL || count == 0)
    {
      policy_free_split (toks);
      return;
    }

  if (count >= 2 && strcmp (toks[0], "default") == 0)
    {
      int a = policy_action_from_word (toks[1]);
      if (a < 0)
        fprintf (stderr,
                 "bash: %s:%d: invalid default action '%s' (use allow|deny)\n",
                 path, lineno, toks[1]);
      else
        default_action = a;
      policy_free_split (toks);
      return;
    }

  {
    int a = policy_action_from_word (toks[0]);
    if (a < 0)
      {
        fprintf (stderr,
                 "bash: %s:%d: unknown directive '%s'\n",
                 path, lineno, toks[0]);
        policy_free_split (toks);
        return;
      }
    if (count < 2)
      {
        fprintf (stderr,
                 "bash: %s:%d: missing command name after '%s'\n",
                 path, lineno, toks[0]);
        policy_free_split (toks);
        return;
      }

    {
      policy_rule *r = (policy_rule *) malloc (sizeof (policy_rule));
      int nflags, i;

      if (r == NULL)
        {
          policy_free_split (toks);
          return;
        }
      r->action = a;
      r->command = strdup (toks[1]);
      r->lineno = lineno;
      r->next = NULL;

      nflags = count - 2;
      if (nflags == 0)
        {
          r->flags = NULL;
        }
      else
        {
          r->flags = (char **) malloc (sizeof (char *) * (nflags + 1));
          if (r->flags == NULL)
            {
              free (r->command);
              free (r);
              policy_free_split (toks);
              return;
            }
          for (i = 0; i < nflags; i++)
            r->flags[i] = strdup (toks[2 + i]);
          r->flags[nflags] = NULL;
        }

      /* Append to preserve declaration order; first match wins. */
      if (rules_head == NULL)
        rules_head = r;
      else
        {
          policy_rule *cur = rules_head;
          while (cur->next != NULL)
            cur = cur->next;
          cur->next = r;
        }
    }
  }

  policy_free_split (toks);
}

static int
policy_load_file (const char *path)
{
  FILE *fp;
  char buf[4096];
  int lineno = 0;

  fp = fopen (path, "r");
  if (fp == NULL)
    return 0;

  while (fgets (buf, sizeof (buf), fp) != NULL)
    {
      size_t n;
      lineno++;
      n = strlen (buf);
      while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
      policy_parse_line (buf, lineno, path);
    }

  fclose (fp);
  free (policy_path);
  policy_path = strdup (path);
  return 1;
}

static char *
policy_home_path (void)
{
  const char *home = getenv ("HOME");
  char *p;
  size_t len;

  if (home == NULL)
    {
      struct passwd *pw = getpwuid (getuid ());
      if (pw && pw->pw_dir)
        home = pw->pw_dir;
    }
  if (home == NULL)
    return NULL;

  len = strlen (home) + strlen ("/.bash.policy") + 1;
  p = (char *) malloc (len);
  if (p == NULL)
    return NULL;
  snprintf (p, len, "%s/.bash.policy", home);
  return p;
}

/* ---------------------------------------------------------------------- */
/* Public API                                                              */
/* ---------------------------------------------------------------------- */

void
governance_reload (void)
{
  const char *env;
  char *home_path;

  policy_free_all ();

  env = getenv ("BASH_POLICY");
  if (env != NULL && *env != '\0')
    {
      if (policy_load_file (env))
        return;
      /* If BASH_POLICY is set but unreadable, complain loudly and fall back. */
      fprintf (stderr, "bash: BASH_POLICY=%s: %s\n", env, strerror (errno));
    }

  home_path = policy_home_path ();
  if (home_path != NULL)
    {
      if (policy_load_file (home_path))
        {
          free (home_path);
          return;
        }
      free (home_path);
    }

  policy_load_file ("/etc/bash.policy");
}

void
governance_init (void)
{
  if (initialized)
    return;
  initialized = 1;
  governance_reload ();
}

static int
rule_matches (policy_rule *r, const char *cmdname, char **argv)
{
  /* Command must match. */
  if (!policy_glob_match (r->command, cmdname))
    return 0;

  /* If no flag list, the rule applies to the command unconditionally. */
  if (r->flags == NULL)
    return 1;

  /* Otherwise, the rule matches if ANY of its flag patterns matches any
     argv element after argv[0]. */
  {
    int i, j;
    for (i = 1; argv[i] != NULL; i++)
      {
        for (j = 0; r->flags[j] != NULL; j++)
          {
            if (policy_glob_match (r->flags[j], argv[i]))
              return 1;
          }
      }
  }
  return 0;
}

int
governance_check (char **argv, int quiet)
{
  policy_rule *r;
  const char *cmdname;
  int action;
  policy_rule *matched = NULL;

  governance_init ();

  if (argv == NULL || argv[0] == NULL)
    return GOVERNANCE_ALLOW;

  cmdname = policy_basename (argv[0]);

  for (r = rules_head; r != NULL; r = r->next)
    {
      if (rule_matches (r, cmdname, argv))
        {
          matched = r;
          break;
        }
    }

  action = matched ? matched->action : default_action;

  if (action == POLICY_DENY)
    {
      if (!quiet)
        {
          if (matched && matched->flags != NULL)
            fprintf (stderr,
                     "bash: governance: command '%s' denied by policy "
                     "(rule at %s:%d)\n",
                     cmdname,
                     policy_path ? policy_path : "(policy)",
                     matched->lineno);
          else if (matched)
            fprintf (stderr,
                     "bash: governance: command '%s' denied by policy "
                     "(rule at %s:%d)\n",
                     cmdname,
                     policy_path ? policy_path : "(policy)",
                     matched->lineno);
          else
            fprintf (stderr,
                     "bash: governance: command '%s' denied by default policy\n",
                     cmdname);
        }
      return GOVERNANCE_DENY;
    }

  return GOVERNANCE_ALLOW;
}

int
governance_check_words (WORD_LIST *words, int quiet)
{
  char **argv;
  int argc, i;
  WORD_LIST *w;
  int result;

  if (words == NULL || words->word == NULL || words->word->word == NULL)
    return GOVERNANCE_ALLOW;

  argc = 0;
  for (w = words; w != NULL; w = w->next)
    argc++;

  argv = (char **) malloc (sizeof (char *) * (argc + 1));
  if (argv == NULL)
    return GOVERNANCE_ALLOW;

  i = 0;
  for (w = words; w != NULL; w = w->next)
    argv[i++] = w->word ? w->word->word : (char *) "";
  argv[i] = NULL;

  result = governance_check (argv, quiet);
  free (argv);
  return result;
}
