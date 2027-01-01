package model

import (
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// validateSource checks the options of a source that cannot be left to fail at the provider:
// a local file path must stay in the subscription directories, and the filters, renames and
// patch must be valid regular expressions, sizes and JSON so a bad rule never drops or
// patches servers silently.
func validateSource(source *Source) error {
	if source.Type != "tunnel" && strings.HasPrefix(source.URL, "/") {
		if err := ValidateLocalPath(source.URL); err != nil {
			return E.Cause(err, "url of a local subscription")
		}
	}
	if err := ValidateTransformOptions(source.TransformOptions()); err != nil {
		return E.Cause(err, "subscription filter or override")
	}
	return nil
}
