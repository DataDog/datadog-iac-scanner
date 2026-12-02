/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
)

func (rem *bareRemote) runNetworkGitWith(
	ctx context.Context, command gitNetworkCommand, output gitOutputFunc,
) ([]byte, error) {
	if rem.transport == sshScheme {
		return runGitSSHCommand(ctx, rem.policy, rem.cloneURL, command, output)
	}
	return runGitHTTPSCommand(rem.policy, rem.cloneURL, command, output)
}

func (rem *bareRemote) runNetworkGit(ctx context.Context, command gitNetworkCommand) ([]byte, error) {
	return rem.runNetworkGitThen(ctx, command, nil)
}

// runNetworkGitThen runs after once command succeeds, while the clone is still
// held exclusively, so another fetch cannot replace FETCH_HEAD in between.
func (rem *bareRemote) runNetworkGitThen(
	ctx context.Context, command gitNetworkCommand, after func() error,
) ([]byte, error) {
	rem.networkMu.Lock()
	defer rem.networkMu.Unlock()
	defer rem.writes.Add(1)

	var terminalBudgetErr error
	output := func(cmd *exec.Cmd) ([]byte, error) {
		if terminalBudgetErr != nil {
			return nil, terminalBudgetErr
		}
		objectsDir := filepath.Join(rem.barePath, "objects")
		existing, err := snapshotTree(objectsDir)
		if err != nil {
			return nil, err
		}
		out, err := runGitCommandWithResourceBudget(
			ctx, cmd, rem.barePath, ResourceBudgetFromContext(ctx),
		)
		if err != nil {
			rollbackTree(objectsDir, existing)
			var budgetErr *BudgetExceededError
			if errors.As(err, &budgetErr) {
				terminalBudgetErr = err
			}
		}
		return out, err
	}
	out, err := rem.runNetworkGitWith(ctx, command, output)
	if terminalBudgetErr != nil {
		return out, terminalBudgetErr
	}
	if err == nil && after != nil {
		err = after()
	}
	return out, err
}

func (rem *bareRemote) archiveGitCommand(ctx context.Context, remote string, extraConfig, args []string) *exec.Cmd {
	full := make([]string, 0, len(extraConfig)+len(args)+2)
	full = append(full, extraConfig...)
	full = append(full, "-c", "remote.origin.url="+remote)
	full = append(full, args...)
	return gitInDir(ctx, rem.barePath, full...)
}

// archiveCommand prepares git archive against the bare clone. A blob:none clone
// may lazily fetch missing blobs; that fetch is pointed at the destination the
// policy just validated. SSH returns one prep per validated address.
func (rem *bareRemote) archiveCommand(ctx context.Context, args []string) ([]archivePrep, error) {
	command := func(remote string, extraConfig []string) *exec.Cmd {
		return rem.archiveGitCommand(ctx, remote, extraConfig, args)
	}
	if rem.transport == sshScheme {
		return prepareGitSSHArchives(ctx, rem.policy, rem.cloneURL, command)
	}
	cmd, cleanup, err := prepareGitHTTPSCommand(rem.policy, rem.cloneURL, command)
	if err != nil {
		return nil, err
	}
	return []archivePrep{{cmd: cmd, cleanup: cleanup}}, nil
}

func (rem *bareRemote) ensureClone(ctx context.Context) error {
	if rem.cloneOK.Load() {
		return nil
	}
	rem.cloneMu.Lock()
	defer rem.cloneMu.Unlock()
	if rem.cloneOK.Load() {
		return nil
	}
	if err, failed := rem.cloneErrs[rem.transport]; failed {
		return err
	}
	err := rem.doClone(ctx)
	if err != nil {
		if rem.cloneErrs == nil {
			rem.cloneErrs = make(map[string]error)
		}
		rem.cloneErrs[rem.transport] = err
	}
	return err
}

// doClone checks for an existing bare clone, validates it, and attempts a fresh
// clone with retries if needed. It is always called while holding cloneMu.
func (rem *bareRemote) doClone(ctx context.Context) error {
	if info, err := os.Stat(rem.barePath); err == nil && info.IsDir() {
		// Validate that the directory is a real bare repo, not a partial clone
		// left by a killed process. This is a local-only read (no network, no
		// pack-file I/O) so it intentionally bypasses the acquireGitProc semaphore,
		// which is reserved for operations that meaningfully consume system resources.
		if gitInDir(ctx, rem.barePath, "rev-parse", "--git-dir").Run() == nil &&
			rem.cachedConfigIsSafe(ctx) {
			if gitInDir(ctx, rem.barePath, "remote", "set-url", "origin", rem.cloneURL).Run() == nil {
				rem.cloneOK.Store(true)
				return nil
			}
		}
		// Partial or corrupt clone — remove and reclone.
		_ = os.RemoveAll(rem.barePath)
	}
	var lastErr error
	for attempt := 0; attempt < bareCloneAttempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 500 * time.Millisecond
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
		if err := os.MkdirAll(filepath.Dir(rem.barePath), dirPerm); err != nil {
			lastErr = err
			continue
		}
		_ = os.RemoveAll(rem.barePath)
		release, err := acquireGitProc(ctx)
		if err != nil {
			lastErr = err
			continue
		}
		if _, urlErr := gitSafeArg(rem.cloneURL); urlErr != nil {
			lastErr = urlErr
			continue
		}
		out, cloneErr := rem.runNetworkGit(ctx, func(remote string, extraConfig []string) *exec.Cmd {
			return gitCloneBare(ctx, remote, rem.barePath, extraConfig)
		})
		release()
		if cloneErr == nil {
			// The clone contacted a policy-validated address literal, which git records
			// as origin. Persist the canonical hostname instead so a later run does not
			// reuse an address that has since moved.
			_ = gitInDir(ctx, rem.barePath, "remote", "set-url", "origin", rem.cloneURL).Run()
			rem.cloneOK.Store(true)
			return nil
		}
		_ = os.RemoveAll(rem.barePath)
		lastErr = newGitFailure(
			fmt.Sprintf("git clone --bare %s: %v\n%s", rem.cloneURL, cloneErr, bytes.TrimSpace(out)),
			"clone --bare", out, cloneErr,
		)
		if !gitCloneRetryable(out, cloneErr) {
			break
		}
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Err(lastErr).Msgf("BareGitResolver: failed to clone %s", rem.cloneURL)
	return lastErr
}

// gitCommandError is a failed network git command. Its message is the text the
// retry and staleness checks read. As a module failure it gets a short reason,
// a code from the output git printed last, and the message as its detail, so
// the output never reaches the reason.
type gitCommandError struct {
	msg, operation, output string
	cause                  error
}

func newGitFailure(msg, operation string, output []byte, cause error) error {
	return &gitCommandError{msg: msg, operation: operation, output: string(output), cause: cause}
}

func (e *gitCommandError) Error() string { return e.msg }

func (e *gitCommandError) Unwrap() error { return e.cause }

// gitOutputCodes are the failure codes of the output git prints for them, in
// priority order: a server that hides private repositories can report both a
// missing repository and an authentication failure.
var gitOutputCodes = []struct {
	code, description string
	pattern           *regexp.Regexp
}{
	{FailureGitAuthRequired, "authentication required",
		regexp.MustCompile(`could not read (username|password)|terminal prompts disabled|` +
			`authentication failed|invalid username or password|permission denied \(publickey`)},
	{FailureGitRepoNotFound, "no such repository",
		regexp.MustCompile(`repository (?:'[^']*' )?not found|does not appear to be a git repository`)},
	{FailureGitRefNotFound, "ref not found",
		regexp.MustCompile(`couldn't find remote ref|not our ref`)},
}

func (e *gitCommandError) unresolved() *tfmodules.UnresolvedError {
	output := strings.ToLower(e.output)
	reason := "git " + e.operation + " failed"
	failure := &tfmodules.UnresolvedError{Reason: reason, Detail: tfmodules.FailureDetail(e.msg), Cause: e}
	for _, known := range gitOutputCodes {
		if known.pattern.MatchString(output) {
			failure.Code = known.code
			failure.Reason += ": " + known.description
			break
		}
	}
	return failure
}

// gitCloneRetryable is false when another attempt cannot succeed without a
// credential or prompt change — typical for private HTTPS sources in CI.
func gitCloneRetryable(out []byte, err error) bool {
	if err == nil {
		return true
	}
	var budgetErr *BudgetExceededError
	if errors.As(err, &budgetErr) {
		return false
	}
	if isSSHAuthFailure(out, err) {
		return false
	}
	blob := strings.ToLower(string(out) + "\n" + err.Error())
	return !strings.Contains(blob, "could not read username") &&
		!strings.Contains(blob, "terminal prompts disabled") &&
		!strings.Contains(blob, "authentication failed") &&
		!strings.Contains(blob, "invalid username or password")
}

func (repo *bareRepo) cachedConfigIsSafe(ctx context.Context) bool {
	out, err := gitInDir(
		ctx,
		repo.barePath,
		"config",
		"--local",
		"--no-includes",
		"--name-only",
		"--null",
		"--list",
	).Output()
	if err != nil {
		return false
	}
	for _, rawKey := range bytes.Split(out, []byte{0}) {
		key := strings.ToLower(strings.TrimSpace(string(rawKey)))
		if key == "" {
			continue
		}
		if strings.HasPrefix(key, "http.") ||
			strings.HasPrefix(key, "url.") ||
			strings.HasPrefix(key, "credential.") ||
			strings.HasPrefix(key, "include.") ||
			strings.HasPrefix(key, "includeif.") ||
			strings.HasPrefix(key, "protocol.") ||
			strings.Contains(key, "proxy") ||
			key == "core.sshcommand" ||
			key == "core.gitproxy" {
			return false
		}
	}
	return true
}

// fetchRef ensures ref is present and returns its canonical commit SHA.
func (rem *bareRemote) fetchRef(ctx context.Context, ref string) (string, error) {
	if looksLikeSHA(ref) {
		return rem.fetchSHARef(ctx, ref)
	}
	return rem.fetchNamedRef(ctx, ref)
}

// fetchSHARef handles the case where ref is already a full 40-char SHA.
// It checks that the object is locally present, fetching it from origin if not.
func (rem *bareRemote) fetchSHARef(ctx context.Context, ref string) (string, error) {
	v, err, _ := rem.fetchSF.Do(rem.sfKey(ref), func() (interface{}, error) {
		safeRef, refErr := gitSafeArg(ref)
		if refErr != nil {
			return "", refErr
		}
		// Local-only read; acquireGitProc is taken only for the network fetch.
		if localReadsStayLocal() && gitLocalInDir(ctx, rem.barePath, "cat-file", "-t", safeRef).Run() == nil {
			return ref, nil // already present
		}
		release, acqErr := acquireGitProc(ctx)
		if acqErr != nil {
			return "", acqErr
		}
		defer release()
		out, err := rem.runNetworkGit(ctx, func(remote string, extraConfig []string) *exec.Cmd {
			args := append(append([]string{}, extraConfig...),
				"fetch", "--filter=blob:none", remote, safeRef)
			return gitInDir(ctx, rem.barePath, args...)
		})
		if err != nil {
			return "", newGitFailure(
				fmt.Sprintf("git fetch %s %s: %v\n%s", rem.cloneURL, ref, err, bytes.TrimSpace(out)),
				"fetch", out, err,
			)
		}
		return ref, nil
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

// fetchNamedRef handles branch/tag refs: it resolves the name to a commit SHA,
// using an in-memory and on-disk cache to avoid unnecessary network fetches.
func (rem *bareRemote) fetchNamedRef(ctx context.Context, ref string) (string, error) {
	// Key on "ref:<name>" so SHA keys and name keys never collide in fetchSF.
	v, err, _ := rem.fetchSF.Do(rem.sfKey("ref:"+ref), func() (interface{}, error) {
		// HEAD moves; do not reuse a cached or clone-time value across scans.
		var stale bareRefEntry
		if !mutableGitRef(ref) {
			if entry, ok := rem.refEntry(ref); ok {
				if entry.fresh(time.Now()) {
					return entry.SHA, nil
				}
				stale = entry
			}
		}

		safeRef, refErr := gitSafeArg(ref)
		if refErr != nil {
			return "", refErr
		}

		// Local fast path: a tag or abbreviated commit already in the bare clone
		// resolves without the network. Branch heads there are only as recent as
		// the clone, so they are always fetched, including a branch the clone
		// has whose name reads like an abbreviated commit. This is a local-only
		// read so it intentionally bypasses acquireGitProc.
		if local, ok := immutableLocalRev(ref, safeRef); ok && localReadsStayLocal() &&
			(!abbreviatedSHA(ref) || !rem.hasLocalBranch(ctx, safeRef)) {
			if out, localErr := gitLocalInDir(ctx, rem.barePath, "rev-parse", "--verify", local+"^{commit}").Output(); localErr == nil {
				if resolved := strings.TrimSpace(string(out)); looksLikeSHA(resolved) {
					rem.storeRef(ref, bareRefEntry{SHA: resolved, Resolved: time.Now()})
					return resolved, nil
				}
			}
		}

		release, acqErr := acquireGitProc(ctx)
		if acqErr != nil {
			return "", acqErr
		}
		defer release()
		fetched, err := rem.fetchNamedRefFromRemote(ctx, ref, safeRef)
		if err != nil {
			return rem.staleRefFallback(ctx, ref, stale, err)
		}
		if !mutableGitRef(ref) {
			rem.storeRef(ref, fetched)
		}
		return fetched.SHA, nil
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

// staleRefFallback serves the commit ref last resolved to when refreshing it
// failed for a reason that may clear up, such as a dropped connection. A ref
// or repository that is gone, or access that is refused, stands: serving the
// old commit would scan content the source no longer has.
func (rem *bareRemote) staleRefFallback(ctx context.Context, ref string, stale bareRefEntry, err error) (string, error) {
	var budgetErr *BudgetExceededError
	if stale.SHA == "" || ctx.Err() != nil || errors.As(err, &budgetErr) || isDestinationDenied(err) ||
		!isTransientFetchError(err) {
		return "", err
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Warn().Err(err).
		Msgf("BareGitResolver: refreshing ref %q of %s failed; using cached commit %s", ref, rem.cloneURL, stale.SHA)
	return stale.SHA, nil
}

// immutableLocalRev names the local ref that ref can only mean when it is a tag
// or an abbreviated commit. Branches and other refs are not served locally.
func immutableLocalRev(ref, safeRef string) (string, bool) {
	switch {
	case mutableGitRef(ref):
		return "", false
	case strings.HasPrefix(ref, "refs/tags/"), abbreviatedSHA(ref):
		return safeRef, true
	case strings.HasPrefix(ref, "refs/"):
		return "", false
	default:
		return "refs/tags/" + safeRef, true
	}
}

// hasLocalBranch reports whether the bare clone has a branch named name.
func (rem *bareRemote) hasLocalBranch(ctx context.Context, name string) bool {
	return gitLocalInDir(ctx, rem.barePath, "show-ref", "--verify", "--quiet", "refs/heads/"+name).Run() == nil
}

func abbreviatedSHA(ref string) bool {
	if len(ref) < 7 || len(ref) >= gitSHALength {
		return false
	}
	for _, c := range ref {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// fetchNamedRefFromRemote shallow-fetches ref, retrying without --depth only
// when the server rejects the shallow fetch itself.
func (rem *bareRemote) fetchNamedRefFromRemote(ctx context.Context, ref, safeRef string) (bareRefEntry, error) {
	var fetched bareRefEntry
	readFetchHead := func() error {
		var err error
		fetched, err = rem.readFetchHead(ctx, ref)
		return err
	}
	out, err := rem.runNetworkGitThen(ctx, func(remote string, extraConfig []string) *exec.Cmd {
		args := append(append([]string{}, extraConfig...),
			"fetch", "--filter=blob:none", "--depth=1", remote, safeRef)
		return gitInDir(ctx, rem.barePath, args...)
	}, readFetchHead)
	if err == nil {
		return fetched, nil
	}
	var budgetErr *BudgetExceededError
	if errors.As(err, &budgetErr) || !isShallowUnsupportedMessage(err.Error()+"\n"+string(out)) {
		return bareRefEntry{}, newGitFailure(
			fmt.Sprintf("git fetch %s %s: %v\n%s", rem.cloneURL, ref, err, bytes.TrimSpace(out)),
			"fetch", out, err,
		)
	}
	out2, err2 := rem.runNetworkGitThen(ctx, func(remote string, extraConfig []string) *exec.Cmd {
		args := append(append([]string{}, extraConfig...),
			"fetch", "--filter=blob:none", remote, safeRef)
		return gitInDir(ctx, rem.barePath, args...)
	}, readFetchHead)
	if err2 != nil {
		return bareRefEntry{}, newGitFailure(
			fmt.Sprintf("git fetch %s %s: %v\n%s\n%s", rem.cloneURL, ref, err2, bytes.TrimSpace(out), bytes.TrimSpace(out2)),
			"fetch", out2, err2,
		)
	}
	return fetched, nil
}

// readFetchHead resolves the commit a fetch of ref left in FETCH_HEAD, peeling
// annotated tags, and records whether the fetched ref was a tag.
func (rem *bareRemote) readFetchHead(ctx context.Context, ref string) (bareRefEntry, error) {
	sha, err := gitInDir(ctx, rem.barePath, "rev-parse", "--verify", "FETCH_HEAD^{commit}").Output()
	if err != nil {
		return bareRefEntry{}, fmt.Errorf("git rev-parse FETCH_HEAD: %w", err)
	}
	resolved := strings.TrimSpace(string(sha))
	if !looksLikeSHA(resolved) {
		return bareRefEntry{}, fmt.Errorf("unexpected FETCH_HEAD value %q for ref %s", resolved, ref)
	}
	head, err := os.ReadFile(filepath.Join(rem.barePath, "FETCH_HEAD"))
	if err != nil {
		return bareRefEntry{}, fmt.Errorf("reading FETCH_HEAD: %w", err)
	}
	return bareRefEntry{SHA: resolved, Moving: !fetchedTag(head), Resolved: time.Now()}, nil
}

// fetchedTag reports whether FETCH_HEAD records a tag. Its lines read
// "<sha>\t<not-for-merge>\t<kind> '<name>' of <url>", where kind is "branch",
// "tag", or empty for any other ref.
func fetchedTag(fetchHead []byte) bool {
	line, _, _ := bytes.Cut(fetchHead, []byte("\n"))
	fields := bytes.SplitN(line, []byte("\t"), 3)
	return len(fields) == 3 && bytes.HasPrefix(fields[2], []byte("tag '"))
}
