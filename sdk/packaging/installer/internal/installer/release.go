package installer

import "encoding/json"

type Release struct {
	Revision     string            `json:"revision"`
	ID           string            `json:"id"`
	Architecture string            `json:"architecture"`
	Components   map[string]string `json:"components"`
}

func ParseRelease(data []byte) (Release, error) {
	var release Release
	if err := json.Unmarshal(data, &release); err != nil {
		return Release{}, err
	}
	return release, nil
}
