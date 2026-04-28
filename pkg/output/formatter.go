// Package output provides formatting and rendering for scan results.
// Supports table, JSON, and file output targets.
package output

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Format specifies the output encoding.
type Format int

const (
	FormatTable Format = iota
	FormatJSON
)

// Renderable is implemented by any result type that can be displayed.
type Renderable interface {
	// TableHeaders returns column headers for tabular display.
	TableHeaders() []string
	// TableRows returns rows of string values aligned with headers.
	TableRows() [][]string
	// Summary returns a one-line summary string.
	Summary() string
}

// Render formats and outputs a Renderable result set.
// If outputFile is non-empty, results are written to the file instead of stdout.
func Render(data Renderable, format Format, outputFile string) error {
	var content string
	var err error

	switch format {
	case FormatJSON:
		content, err = renderJSON(data)
	default:
		content, err = renderTable(data)
	}

	if err != nil {
		return fmt.Errorf("render: %w", err)
	}

	if outputFile != "" {
		return os.WriteFile(outputFile, []byte(content), 0644)
	}

	fmt.Print(content)
	return nil
}

func renderJSON(data interface{}) (string, error) {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func renderTable(data Renderable) (string, error) {
	headers := data.TableHeaders()
	rows := data.TableRows()

	if len(headers) == 0 {
		return data.Summary() + "\n", nil
	}

	// Calculate column widths
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	var sb strings.Builder

	// Header row
	sb.WriteString("  ")
	for i, h := range headers {
		sb.WriteString(fmt.Sprintf("%-*s  ", widths[i], h))
	}
	sb.WriteString("\n  ")
	for i := range headers {
		sb.WriteString(strings.Repeat("─", widths[i]))
		sb.WriteString("  ")
	}
	sb.WriteString("\n")

	// Data rows
	for _, row := range rows {
		sb.WriteString("  ")
		for i, cell := range row {
			if i < len(widths) {
				sb.WriteString(fmt.Sprintf("%-*s  ", widths[i], cell))
			}
		}
		sb.WriteString("\n")
	}

	sb.WriteString("\n  ")
	sb.WriteString(data.Summary())
	sb.WriteString("\n")

	return sb.String(), nil
}
