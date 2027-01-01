package subscription

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIP008ArrayAndObject(t *testing.T) {
	t.Parallel()
	array := `[
	  {"server":"one.example.net","server_port":8388,"method":"aes-256-gcm","password":"pw1","remarks":"First SS"},
	  {"server":"two.example.net","server_port":"8389","method":"chacha20-ietf-poly1305","password":"pw2","name":"Second SS","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=h.example.com"},
	  {"server":"three.example.net","server_port":0,"method":"aes-256-gcm","password":"pw3"},
	  {"server":"four.example.net","server_port":8388,"method":"aes-256-gcm","password":""},
	  {"server":"five.example.net","server_port":8388,"password":"pw5"},
	  {"server":"six.example.net","server_port":8388,"method":"aes-256-gcm","password":"pw6","plugin":"unknown-plugin"},
	  {"server":"seven.example.net","server_port":8388,"method":"aes-256-gcm","password":"pw7","tag":"Tag Name"}
	]`
	list, err := ParseList(context.Background(), []byte(array), realCodec)
	require.NoError(t, err)
	require.Equal(t, FormatSIP008, list.Format)
	require.Len(t, list.Servers, 7)

	one := list.Servers[0]
	require.True(t, one.Usable(), one.Reason)
	require.Equal(t, "First SS", one.Name)
	m := outboundMap(t, one)
	require.Equal(t, "shadowsocks", m["type"])
	require.Equal(t, float64(8388), m["server_port"])
	require.Contains(t, one.Link, "ss://")

	two := list.Servers[1]
	require.True(t, two.Usable(), two.Reason)
	require.Equal(t, "Second SS", two.Name)
	require.Equal(t, "obfs=http;obfs-host=h.example.com", outboundMap(t, two)["plugin_opts"])

	for _, idx := range []int{2, 3, 4, 5} {
		require.False(t, list.Servers[idx].Usable(), "index %d", idx)
		require.NotEmpty(t, list.Servers[idx].Reason, "index %d", idx)
	}
	require.True(t, list.Servers[6].Usable(), list.Servers[6].Reason)
	require.Equal(t, "Tag Name", list.Servers[6].Name)

	obj := `{"version":"1","servers":[` + `{"server":"one.example.net","server_port":8388,"method":"aes-256-gcm","password":"pw1","remarks":"First SS"}` + `]}`
	objList, err := ParseList(context.Background(), []byte(obj), realCodec)
	require.NoError(t, err)
	require.Equal(t, FormatSIP008, objList.Format)
	require.Len(t, objList.Servers, 1)
	require.True(t, objList.Servers[0].Usable(), objList.Servers[0].Reason)
	require.Equal(t, one.ID, objList.Servers[0].ID, "same SS server has the same identity")

	b64 := base64.StdEncoding.EncodeToString([]byte(obj))
	b64List, err := ParseList(context.Background(), []byte(b64), realCodec)
	require.NoError(t, err)
	require.Equal(t, objList.Servers, b64List.Servers)

	emptyObj, err := ParseList(context.Background(), []byte(`{"servers":[]}`), realCodec)
	_ = emptyObj
	require.Error(t, err)
	require.Equal(t, "nolinks", err.(*Failure).Code)
}
