/*
 * © 2026 Snyk Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package code

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rs/zerolog"
	codeClientSarif "github.com/snyk/code-client-go/sarif"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pqcFixturePath is a Snyk Code SARIF capture of four small projects (Go, Java,
// JavaScript, Python) that use classical public-key cryptography. It holds 39
// results of the released NonPqcEncryption rule and nothing else.
const pqcFixturePath = "testdata/pqc_phase0.sarif.json"

func readPqcFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(pqcFixturePath)
	require.NoError(t, err)
	return data
}

func TestConvertSARIFJSONToIssues_RuleIDs(t *testing.T) {
	logger := zerolog.Nop()
	sarif := readPqcFixture(t)
	basePath := t.TempDir()

	testCases := []struct {
		name          string
		ruleIDs       []string
		expectedCount int
		expectedRules []string
	}{
		{
			name:          "no filter returns every finding",
			ruleIDs:       nil,
			expectedCount: 39,
			expectedRules: []string{"go/NonPqcEncryption", "java/NonPqcEncryption", "javascript/NonPqcEncryption", "python/NonPqcEncryption"},
		},
		{
			name:          "full rule ID selects one language",
			ruleIDs:       []string{"python/NonPqcEncryption"},
			expectedCount: 9,
			expectedRules: []string{"python/NonPqcEncryption"},
		},
		{
			name:          "bare rule name matches every language",
			ruleIDs:       []string{"NonPqcEncryption"},
			expectedCount: 39,
			expectedRules: []string{"go/NonPqcEncryption", "java/NonPqcEncryption", "javascript/NonPqcEncryption", "python/NonPqcEncryption"},
		},
		{
			name:          "several full rule IDs",
			ruleIDs:       []string{"go/NonPqcEncryption", "java/NonPqcEncryption"},
			expectedCount: 21,
			expectedRules: []string{"go/NonPqcEncryption", "java/NonPqcEncryption"},
		},
		{
			name:          "unknown rule ID returns nothing",
			ruleIDs:       []string{"python/DoesNotExist"},
			expectedCount: 0,
		},
		{
			name:          "full rule ID for another language returns nothing",
			ruleIDs:       []string{"rust/NonPqcEncryption"},
			expectedCount: 0,
		},
		{
			name:          "a substring of the rule name does not match",
			ruleIDs:       []string{"Pqc"},
			expectedCount: 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issues, err := ConvertSARIFJSONToIssues(&logger, sarif, basePath, ConvertOptions{RuleIDs: tc.ruleIDs})
			require.NoError(t, err)
			require.Len(t, issues, tc.expectedCount)

			seenRules := map[string]bool{}
			for _, issue := range issues {
				seenRules[issue.ID] = true
			}
			require.ElementsMatch(t, tc.expectedRules, slices.Collect(maps.Keys(seenRules)))
		})
	}
}

func TestConvertSARIFJSONToIssues_PqcFields(t *testing.T) {
	logger := zerolog.Nop()
	basePath := t.TempDir()

	issues, err := ConvertSARIFJSONToIssues(&logger, readPqcFixture(t), basePath, ConvertOptions{RuleIDs: []string{"NonPqcEncryption"}})
	require.NoError(t, err)
	require.NotEmpty(t, issues)

	for _, issue := range issues {
		assert.Equal(t, "Low", issue.Severity, issue.ID)
		assert.Equal(t, []string{"CWE-327"}, issue.CWEs, issue.ID)
		assert.Equal(t, "Use of non-post-quantum cryptography", issue.Title, issue.ID)
		// The truncated message must still name the algorithm.
		assert.Contains(t, issue.Message, "cryptographic algorithm ", issue.ID)
		assert.True(t, strings.HasPrefix(issue.FilePath, basePath), "path %q is not under %q", issue.FilePath, basePath)
		assert.Positive(t, issue.Line, issue.ID)
		assert.True(t, utf8.ValidString(issue.Message), issue.ID)
	}
}

// sarifResult describes one result for buildSarif.
type sarifResult struct {
	ruleID     string
	category   string
	uri        string
	message    string
	suppressed bool
}

// buildSarif builds a minimal single-run SARIF document, one rule per result.
func buildSarif(t *testing.T, results ...sarifResult) []byte {
	t.Helper()
	var doc codeClientSarif.SarifDocument
	run := codeClientSarif.Run{}
	for _, r := range results {
		// Like Snyk Code, name the rule after its ID without the language prefix.
		_, ruleName, _ := strings.Cut(r.ruleID, "/")
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, codeClientSarif.Rule{
			ID:               r.ruleID,
			Name:             ruleName,
			ShortDescription: codeClientSarif.ShortDescription{Text: "Short description"},
			Properties:       codeClientSarif.RuleProperties{Categories: []string{r.category}, Cwe: []string{"CWE-327"}},
		})
		result := codeClientSarif.Result{
			RuleID:  r.ruleID,
			Level:   "note",
			Message: codeClientSarif.ResultMessage{Text: r.message},
			Locations: []codeClientSarif.Location{{
				PhysicalLocation: codeClientSarif.PhysicalLocation{
					ArtifactLocation: codeClientSarif.ArtifactLocation{URI: r.uri},
					Region:           codeClientSarif.Region{StartLine: 3, EndLine: 3, StartColumn: 1, EndColumn: 10},
				},
			}},
		}
		if r.suppressed {
			result.Suppressions = []codeClientSarif.Suppression{{Status: codeClientSarif.Accepted, Justification: "test"}}
		}
		run.Results = append(run.Results, result)
	}
	doc.Runs = []codeClientSarif.Run{run}
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	return data
}

func TestConvertSARIFJSONToIssues_IncludeIgnores(t *testing.T) {
	logger := zerolog.Nop()
	sarif := buildSarif(t,
		sarifResult{ruleID: "python/NonPqcEncryption", category: "Security", uri: "a.py", message: "open"},
		sarifResult{ruleID: "python/NonPqcEncryption", category: "Security", uri: "b.py", message: "ignored", suppressed: true},
	)

	testCases := []struct {
		name           string
		includeIgnores bool
		expectedFiles  []string
	}{
		{name: "ignored results are dropped by default", includeIgnores: false, expectedFiles: []string{"a.py"}},
		{name: "ignored results are kept on request", includeIgnores: true, expectedFiles: []string{"a.py", "b.py"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issues, err := ConvertSARIFJSONToIssues(&logger, sarif, "", ConvertOptions{IncludeIgnores: tc.includeIgnores})
			require.NoError(t, err)
			var files []string
			for _, issue := range issues {
				files = append(files, filepath.Base(issue.FilePath))
				assert.Equal(t, filepath.Base(issue.FilePath) == "b.py", issue.IsIgnored)
			}
			require.ElementsMatch(t, tc.expectedFiles, files)
		})
	}
}

func TestConvertSARIFJSONToIssues_SkipsNonSecurityRules(t *testing.T) {
	logger := zerolog.Nop()
	sarif := buildSarif(t,
		sarifResult{ruleID: "python/NonPqcEncryption", category: "Security", uri: "a.py", message: "kept"},
		sarifResult{ruleID: "python/SomeQualityRule", category: "Defect", uri: "b.py", message: "dropped"},
	)

	issues, err := ConvertSARIFJSONToIssues(&logger, sarif, "", ConvertOptions{})
	require.NoError(t, err)
	require.Len(t, issues, 1)
	require.Equal(t, "python/NonPqcEncryption", issues[0].ID)
}

func TestConvertSARIFJSONToIssues_FilterRunsBeforePathDecoding(t *testing.T) {
	logger := zerolog.Nop()
	// "%zz" is not a valid percent-escape, so decoding that path fails.
	sarif := buildSarif(t,
		sarifResult{ruleID: "python/NonPqcEncryption", category: "Security", uri: "good.py", message: "requested"},
		sarifResult{ruleID: "python/OtherRule", category: "Security", uri: "bad%zz.py", message: "not requested"},
	)

	t.Run("an undecodable path in a filtered-out result does not fail the conversion", func(t *testing.T) {
		issues, err := ConvertSARIFJSONToIssues(&logger, sarif, "", ConvertOptions{RuleIDs: []string{"NonPqcEncryption"}})
		require.NoError(t, err)
		require.Len(t, issues, 1)
		require.Equal(t, "good.py", issues[0].FilePath)
	})

	t.Run("without a filter the undecodable path is still an error", func(t *testing.T) {
		_, err := ConvertSARIFJSONToIssues(&logger, sarif, "", ConvertOptions{})
		require.Error(t, err)
	})
}

func TestConvertSARIFJSONToIssues_RuleIDsIncludeTestFileVariant(t *testing.T) {
	logger := zerolog.Nop()
	sarif := buildSarif(t,
		sarifResult{ruleID: "javascript/HardcodedSecret", category: "Security", uri: "app.js", message: "in source"},
		sarifResult{ruleID: "javascript/HardcodedSecret/test", category: "Security", uri: "app.test.js", message: "in a test"},
		sarifResult{ruleID: "javascript/DangerousEval/test", category: "Security", uri: "eval.test.js", message: "other rule"},
	)

	testCases := []struct {
		name          string
		ruleIDs       []string
		expectedFiles []string
	}{
		{name: "rule name", ruleIDs: []string{"HardcodedSecret"}, expectedFiles: []string{"app.js", "app.test.js"}},
		{name: "full rule ID", ruleIDs: []string{"javascript/HardcodedSecret"}, expectedFiles: []string{"app.js", "app.test.js"}},
		{name: "test-file variant only", ruleIDs: []string{"HardcodedSecret/test"}, expectedFiles: []string{"app.test.js"}},
		{name: "the suffix alone matches nothing", ruleIDs: []string{"test"}, expectedFiles: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issues, err := ConvertSARIFJSONToIssues(&logger, sarif, "", ConvertOptions{RuleIDs: tc.ruleIDs})
			require.NoError(t, err)
			var files []string
			for _, issue := range issues {
				files = append(files, issue.FilePath)
			}
			require.ElementsMatch(t, tc.expectedFiles, files)
		})
	}
}

func Test_matchesRule(t *testing.T) {
	testCases := []struct {
		name     string
		ruleID   string
		ruleName string
		wanted   []string
		expected bool
	}{
		{name: "empty list matches everything", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: nil, expected: true},
		{name: "exact full ID", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"go/NonPqcEncryption"}, expected: true},
		{name: "rule name", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"NonPqcEncryption"}, expected: true},
		{name: "full ID of another language", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"java/NonPqcEncryption"}, expected: false},
		{name: "case is ignored for the name", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"nonpqcencryption"}, expected: true},
		{name: "case is ignored for the full ID", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"Go/NONPQCENCRYPTION"}, expected: true},
		{name: "case is ignored for a test variant", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"hardcodedsecret"}, expected: true},
		{name: "substring", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"Pqc"}, expected: false},
		{name: "one of several", ruleID: "go/NonPqcEncryption", ruleName: "NonPqcEncryption", wanted: []string{"Other", "NonPqcEncryption"}, expected: true},
		{name: "rule ID without a prefix", ruleID: "NonPqcEncryption", wanted: []string{"NonPqcEncryption"}, expected: true},
		{name: "no name: an entry is not matched against the ID's last part", ruleID: "go/NonPqcEncryption", wanted: []string{"NonPqcEncryption"}, expected: false},
		{name: "no name: an empty entry matches nothing", ruleID: "go/NonPqcEncryption", wanted: []string{""}, expected: false},
		{name: "test variant by its full ID", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"javascript/HardcodedSecret/test"}, expected: true},
		{name: "test variant by its name", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"HardcodedSecret/test"}, expected: true},
		{name: "test variant by the base full ID", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"javascript/HardcodedSecret"}, expected: true},
		{name: "test variant by the base name", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"HardcodedSecret"}, expected: true},
		{name: "test variant not by the suffix alone", ruleID: "javascript/HardcodedSecret/test", ruleName: "HardcodedSecret/test", wanted: []string{"test"}, expected: false},
		{name: "a test-variant entry does not select the base rule", ruleID: "javascript/HardcodedSecret", ruleName: "HardcodedSecret", wanted: []string{"HardcodedSecret/test"}, expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, matchesRule(tc.ruleID, tc.ruleName, tc.wanted))
		})
	}
}

func TestSarifConverter_getMessage(t *testing.T) {
	converter := SarifConverter{}
	rule := codeClientSarif.Rule{ShortDescription: codeClientSarif.ShortDescription{Text: "Title"}}
	// "Title: " is 7 bytes, so 92 ASCII bytes put byte 99 at the start of a
	// 3-byte "€" and byte 100 in its middle.
	multiByte := strings.Repeat("a", 92) + strings.Repeat("€", 5)

	testCases := []struct {
		name     string
		message  string
		expected string
	}{
		{
			name:     "short message is unchanged",
			message:  "short",
			expected: "Title: short",
		},
		{
			name:     "long ASCII message is cut at 100 bytes",
			message:  strings.Repeat("b", 200),
			expected: "Title: " + strings.Repeat("b", 93) + "...",
		},
		{
			name:     "cut never splits a multi-byte character",
			message:  multiByte,
			expected: "Title: " + strings.Repeat("a", 92) + "...",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := converter.getMessage(codeClientSarif.Result{Message: codeClientSarif.ResultMessage{Text: tc.message}}, rule)
			require.Equal(t, tc.expected, got)
			require.True(t, utf8.ValidString(got))
		})
	}
}
