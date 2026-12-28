//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"net/http"

	"github.com/majestrate/procmon/internal/version"
)

func (s *Server) serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.openAPIDoc())
}

func (s *Server) openAPIDoc() map[string]any {
	bearer := []any{map[string]any{"oauth2": []any{}}}
	cursorParam := param("cursor", "query", "opaque encrypted pagination cursor returned as next_cursor by a previous page", false)
	nextCursorProp := map[string]any{
		"type":        "string",
		"description": "opaque encrypted cursor for the next page; omitted when there are no more results",
	}
	statsParams := []any{
		param("container", "query", "LXC payload name", false),
		paramType("pid", "query", "integer", "process id (thread group id)", false),
		paramType("tid", "query", "integer", "thread id", false),
		paramType("ppid", "query", "integer", "parent process id (parent thread group id)", false),
		paramType("uid", "query", "integer", "host user id", false),
		param("comm", "query", "thread name observed for that id, at most 16 bytes", false),
		param("cgroup_path", "query", "container-relative cgroup path, such as /system.slice/nginx.service", false),
		param("syscall", "query", "syscall name, such as read", false),
		param("since", "query", "RFC3339 timestamp, or a duration such as 1h meaning now minus that duration. Inclusive on window_end.", false),
		param("until", "query", "RFC3339 timestamp, or a duration such as 5m meaning now minus that duration. Exclusive on window_end.", false),
		paramType("limit", "query", "integer", "maximum rows, from 1 to 10000. Default 1000.", false),
		cursorParam,
	}
	processParams := []any{
		param("container", "query", "LXC payload name", false),
		paramType("pid", "query", "integer", "process id (thread group id)", false),
		paramType("tid", "query", "integer", "thread id", false),
		paramType("ppid", "query", "integer", "parent process id (parent thread group id)", false),
		paramType("uid", "query", "integer", "host user id", false),
		param("comm", "query", "process name, at most 16 bytes", false),
		param("cgroup_path", "query", "container-relative cgroup path, such as /system.slice/nginx.service", false),
		param("since", "query", "RFC3339 timestamp, or a duration such as 1h meaning now minus that duration. Inclusive on window_end.", false),
		param("until", "query", "RFC3339 timestamp, or a duration such as 5m meaning now minus that duration. Exclusive on window_end.", false),
		paramType("limit", "query", "integer", "maximum rows, from 1 to 10000. Default 1000.", false),
		cursorParam,
	}
	uidParams := []any{
		param("container", "query", "LXC payload name", false),
		param("since", "query", "RFC3339 timestamp, or a duration such as 1h meaning now minus that duration. Inclusive on window_end.", false),
		param("until", "query", "RFC3339 timestamp, or a duration such as 5m meaning now minus that duration. Exclusive on window_end.", false),
		paramType("limit", "query", "integer", "maximum rows, from 1 to 10000. Default 1000.", false),
		cursorParam,
	}
	forkParams := []any{
		param("container", "query", "LXC payload name", false),
		paramType("parent_pid", "query", "integer", "parent process id (parent thread group id)", false),
		paramType("child_pid", "query", "integer", "child process id (child thread group id)", false),
		paramType("uid", "query", "integer", "child host user id", false),
		param("comm", "query", "child process name, at most 16 bytes", false),
		param("since", "query", "RFC3339 timestamp, or a duration such as 1h meaning now minus that duration. Inclusive on window_end.", false),
		param("until", "query", "RFC3339 timestamp, or a duration such as 5m meaning now minus that duration. Exclusive on window_end.", false),
		paramType("limit", "query", "integer", "maximum rows, from 1 to 10000. Default 1000.", false),
		cursorParam,
	}
	flushParams := []any{
		param("since", "query", "RFC3339 timestamp, or a duration such as 1h meaning now minus that duration. Inclusive on window_end.", false),
		param("until", "query", "RFC3339 timestamp, or a duration such as 5m meaning now minus that duration. Exclusive on window_end.", false),
		paramType("limit", "query", "integer", "maximum rows, from 1 to 10000. Default 1000.", false),
		cursorParam,
	}
	paths := map[string]any{
		s.oauth.Path("/openapi.json"): map[string]any{
			"get": map[string]any{
				"operationId": "getOpenAPI",
				"summary":     "OpenAPI document for this API",
				"security":    []any{},
				"responses": map[string]any{
					"200": map[string]any{"description": "this document"},
				},
			},
		},
		s.oauth.Path("/v1/syscall-stats"): map[string]any{
			"get": operation("listSyscallStats", "Aggregated syscall counts", statsParams, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"syscall_stats": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/SyscallStat"},
							},
							"next_cursor": nextCursorProp,
						},
						"required": []string{"syscall_stats"},
					},
				},
			}),
		},
		s.oauth.Path("/v1/processes"): map[string]any{
			"get": operation("listProcesses", "Rolled-up process summaries across threads and syscalls", processParams, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"processes": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/Process"},
							},
							"next_cursor": nextCursorProp,
						},
						"required": []string{"processes"},
					},
				},
			}),
		},
		s.oauth.Path("/v1/uids"): map[string]any{
			"get": operation("listUIDs", "Distinct host user ids observed per container in a time range", uidParams, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"uids": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/ContainerUID"},
							},
							"next_cursor": nextCursorProp,
						},
						"required": []string{"uids"},
					},
				},
			}),
		},
		s.oauth.Path("/v1/forks"): map[string]any{
			"get": operation("listForks", "Parent-to-child process relationships from the process_forks view", forkParams, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"forks": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/ProcessFork"},
							},
							"next_cursor": nextCursorProp,
						},
						"required": []string{"forks"},
					},
				},
			}),
		},
		s.oauth.Path("/v1/syscalls"): map[string]any{
			"get": operation("listSyscalls", "Syscall numbers and names for this process", nil, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"syscalls": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/Syscall"},
							},
						},
						"required": []string{"syscalls"},
					},
				},
			}),
		},
		s.oauth.Path("/v1/arch"): map[string]any{
			"get": operation("getHostArch", "Architecture of this process", nil, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{"$ref": "#/components/schemas/HostArch"},
				},
			}),
		},
		s.oauth.Path("/v1/flushes"): map[string]any{
			"get": operation("listFlushes", "Collector flush windows", flushParams, bearer, map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"flushes": map[string]any{
								"type":  "array",
								"items": map[string]any{"$ref": "#/components/schemas/Flush"},
							},
							"next_cursor": nextCursorProp,
						},
						"required": []string{"flushes"},
					},
				},
			}),
		},
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":   "procmon",
			"version": version.Version,
			"description": "Audit record of system calls monitored inside LXC payload cgroups. " +
				"The process speaks plain HTTP on a unix socket and is its own OAuth 2.0 authorization server. " +
				"A TLS terminator in front of that socket forwards the base URL path unchanged. " +
				"Data routes require a bearer access token from the token endpoint using the client_credentials grant.",
		},
		"servers": []any{map[string]any{"url": s.oauth.Origin()}},
		"paths":   paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"oauth2": map[string]any{
					"type":        "oauth2",
					"description": "Client credentials grant. Send the access token as Authorization: Bearer.",
					"flows": map[string]any{
						"clientCredentials": map[string]any{
							"tokenUrl": s.oauth.TokenURL(),
							"scopes":   map[string]any{},
						},
					},
				},
			},
			"schemas": map[string]any{
				"SyscallStat": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"container":     map[string]any{"type": "string"},
						"cgroup_id":     map[string]any{"type": "integer"},
						"pid":           map[string]any{"type": "integer", "nullable": true, "description": "thread group id; null when the sample predates pid collection"},
						"tid":           map[string]any{"type": "integer", "nullable": true, "description": "thread id; null when the sample predates thread ids"},
						"ppid":          map[string]any{"type": "integer", "nullable": true, "description": "parent thread group id; null when the sample predates ppid collection"},
						"uid":           map[string]any{"type": "integer", "nullable": true, "description": "host user id; null when the sample predates uid collection"},
						"container_uid": map[string]any{"type": "integer", "nullable": true, "description": "container-namespace user id mapped from uid_map; null when unavailable"},
						"username":      map[string]any{"type": "string", "nullable": true, "description": "informational username from container /etc/passwd; null when unavailable"},
						"comm":          map[string]any{"type": "string", "description": "name observed for that thread"},
						"cgroup_path":   map[string]any{"type": "string", "nullable": true, "description": "container-relative cgroup path (e.g. /system.slice/nginx.service); null when unavailable"},
						"syscall_nr":    map[string]any{"type": "integer"},
						"syscall_name":  map[string]any{"type": "string"},
						"calls":         map[string]any{"type": "integer"},
						"errors":        map[string]any{"type": "integer"},
						"total_ns":      map[string]any{"type": "integer", "description": "sum of time spent in the call, nanoseconds"},
					},
				},
				"Process": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"container":     map[string]any{"type": "string"},
						"cgroup_id":     map[string]any{"type": "integer"},
						"pid":           map[string]any{"type": "integer", "nullable": true, "description": "thread group id; null when the sample predates pid collection"},
						"ppid":          map[string]any{"type": "integer", "nullable": true, "description": "parent thread group id; null when the sample predates ppid collection"},
						"uid":           map[string]any{"type": "integer", "nullable": true, "description": "host user id; null when the sample predates uid collection"},
						"container_uid": map[string]any{"type": "integer", "nullable": true, "description": "container-namespace user id mapped from uid_map; null when unavailable"},
						"username":      map[string]any{"type": "string", "nullable": true, "description": "informational username from container /etc/passwd; null when unavailable"},
						"comm":          map[string]any{"type": "string", "description": "process name"},
						"cgroup_path":   map[string]any{"type": "string", "nullable": true, "description": "container-relative cgroup path (e.g. /system.slice/nginx.service); null when unavailable"},
						"threads":       map[string]any{"type": "integer", "description": "distinct thread ids observed"},
						"syscalls":      map[string]any{"type": "integer", "description": "distinct syscall numbers observed"},
						"calls":         map[string]any{"type": "integer"},
						"errors":        map[string]any{"type": "integer"},
						"total_ns":      map[string]any{"type": "integer", "description": "sum of time spent in calls, nanoseconds"},
						"first_seen":    map[string]any{"type": "string", "format": "date-time"},
						"last_seen":     map[string]any{"type": "string", "format": "date-time"},
					},
				},
				"ContainerUID": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"container":     map[string]any{"type": "string"},
						"cgroup_id":     map[string]any{"type": "integer"},
						"uid":           map[string]any{"type": "integer", "description": "host user id"},
						"container_uid": map[string]any{"type": "integer", "nullable": true, "description": "container-namespace user id mapped from uid_map; null when unavailable"},
						"username":      map[string]any{"type": "string", "nullable": true, "description": "informational username from container /etc/passwd; null when unavailable"},
						"processes":     map[string]any{"type": "integer", "description": "distinct process ids observed for this uid"},
						"calls":         map[string]any{"type": "integer"},
						"errors":        map[string]any{"type": "integer"},
						"first_seen":    map[string]any{"type": "string", "format": "date-time"},
						"last_seen":     map[string]any{"type": "string", "format": "date-time"},
					},
				},
				"ProcessFork": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"container":            map[string]any{"type": "string"},
						"cgroup_id":            map[string]any{"type": "integer"},
						"parent_pid":           map[string]any{"type": "integer", "description": "parent thread group id"},
						"parent_uid":           map[string]any{"type": "integer", "nullable": true, "description": "parent host user id; null when parent was not observed inside a watched container"},
						"parent_container_uid": map[string]any{"type": "integer", "nullable": true, "description": "parent container-namespace user id; null when unavailable"},
						"parent_username":      map[string]any{"type": "string", "nullable": true, "description": "parent informational username; null when unavailable"},
						"parent_comm":          map[string]any{"type": "string", "nullable": true, "description": "parent process name; null when parent was not observed inside a watched container"},
						"child_pid":            map[string]any{"type": "integer", "description": "child thread group id"},
						"child_uid":            map[string]any{"type": "integer", "nullable": true, "description": "child host user id"},
						"child_container_uid":  map[string]any{"type": "integer", "nullable": true, "description": "child container-namespace user id; null when unavailable"},
						"child_username":       map[string]any{"type": "string", "nullable": true, "description": "child informational username; null when unavailable"},
						"child_comm":           map[string]any{"type": "string", "description": "child process name"},
						"child_cgroup_path":    map[string]any{"type": "string", "nullable": true, "description": "child container-relative cgroup path; null when unavailable"},
						"first_seen":           map[string]any{"type": "string", "format": "date-time"},
						"last_seen":            map[string]any{"type": "string", "format": "date-time"},
					},
				},
				"Syscall": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"syscall_nr":   map[string]any{"type": "integer"},
						"syscall_name": map[string]any{"type": "string"},
					},
				},
				"HostArch": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"machine": map[string]any{"type": "string", "description": "kernel name of this process, x86_64, aarch64, or riscv64"},
						"goarch":  map[string]any{"type": "string", "description": "Go and Debian name of that machine, amd64, arm64, or riscv64"},
					},
					"required": []string{"machine", "goarch"},
				},
				"Flush": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"window_start":    map[string]any{"type": "string", "format": "date-time"},
						"window_end":      map[string]any{"type": "string", "format": "date-time"},
						"container_count": map[string]any{"type": "integer"},
						"row_count":       map[string]any{"type": "integer"},
						"calls":           map[string]any{"type": "integer"},
						"errors":          map[string]any{"type": "integer"},
						"dropped":         map[string]any{"type": "integer"},
						"walks":           map[string]any{"type": "integer"},
					},
				},
			},
		},
	}
}

func operation(id, summary string, params, security []any, content map[string]any) map[string]any {
	responses := map[string]any{
		"200": map[string]any{
			"description": summary,
			"content":     content,
		},
		"401": map[string]any{"description": "missing or rejected bearer token"},
		"500": map[string]any{"description": "internal server error"},
	}
	op := map[string]any{
		"operationId": id,
		"summary":     summary,
		"security":    security,
		"responses":   responses,
	}
	if len(params) > 0 {
		op["parameters"] = params
		responses["400"] = map[string]any{"description": "invalid query parameter"}
	}
	return op
}

func param(name, in, description string, required bool) map[string]any {
	return paramType(name, in, "string", description, required)
}

func paramType(name, in, typ, description string, required bool) map[string]any {
	return map[string]any{
		"name":        name,
		"in":          in,
		"description": description,
		"required":    required,
		"schema":      map[string]any{"type": typ},
	}
}
