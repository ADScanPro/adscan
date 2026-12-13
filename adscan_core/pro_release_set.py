"""The PRO release set: one version, four images, never a mismatched pair.

A PRO release is the scan engine plus the three images of the PRO web console
(backend, frontend, worker), all built at one product version
(``pyproject.toml``) and all current for the set's commit: an image may have been
built from an earlier commit when nothing it carries changed since (2026-12-07,
``scripts/candidate_image_paths.py``); the document records each image's own
build commit next to the set's. The release publishes a small signed document next to
them, ``adscan/pro-release:<version>``, naming the digest of each. The launcher
(``adscan web up``, ``adscan update``) resolves that document, pulls every image
by digest, and switches to the set only when all four are present, so a console
can never run against an engine of another release. Design:
``docs/superpowers/specs/2026-11-20-pro-web-console-edition-gating-design.md``
§ 6.16; plan Task 15.

This module is the ONE place that names:

* the PRO repositories on the licence-authorised registry (read by the
  launcher, the licence server's token service, the publish scripts through
  ``scripts/registry.env``, which ``tests/unit/test_registry_targets_ssot.py``
  holds equal to this module);
* the release-set document's shape, its builder and its validating parser;
* the image labels a PRO web image carries (profile, version, commit).

Standard library only: the launcher, the licence server and the release
scripts import it.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

#: The engine repository (the image ``adscan ci`` and ``adscan start`` run).
PRO_ENGINE_REPOSITORY = "adscan/pro"

#: The web console components, in the order the release set lists them.
PRO_WEB_COMPONENTS: tuple[str, ...] = ("backend", "frontend", "worker")

#: Every component of a release set: the engine first, then the console.
COMPONENT_ENGINE = "engine"
RELEASE_SET_COMPONENTS: tuple[str, ...] = (COMPONENT_ENGINE, *PRO_WEB_COMPONENTS)

#: The console repositories. The edition is in the repository name, so a tag can
#: never be pulled into the wrong edition (the appliance has its own namespace).
PRO_WEB_REPOSITORY_PREFIX = "adscan/pro-web-"
PRO_WEB_REPOSITORIES: dict[str, str] = {c: f"{PRO_WEB_REPOSITORY_PREFIX}{c}" for c in PRO_WEB_COMPONENTS}

#: The release-set document's repository.
PRO_RELEASE_SET_REPOSITORY = "adscan/pro-release"

#: Every repository a PRO licence may pull from (the token service's default
#: scopes for the trial, partner and paid editions).
PRO_REPOSITORIES: tuple[str, ...] = (
    PRO_ENGINE_REPOSITORY,
    *PRO_WEB_REPOSITORIES.values(),
    PRO_RELEASE_SET_REPOSITORY,
)

#: The moving channel tag published next to each version tag.
PRO_CHANNEL_TAG = "stable"

#: The document's schema tag. A reader refuses any other.
RELEASE_SET_SCHEMA = "adscan.pro_release_set/1"
#: The release-set image carries the document twice: as a label (base64 JSON,
#: readable with ``docker image inspect`` and no container) and as this file.
RELEASE_SET_LABEL = "com.adscanpro.pro-release-set"
RELEASE_SET_FILE = "/release-set.json"

#: Labels every PRO web image carries. The profile label is written by the
#: three web Dockerfiles from ``ADSCAN_WEB_PROFILE``; the version label from
#: ``ADSCAN_WEB_VERSION``; the revision label by ``scripts/build_pro_web_images.sh``.
WEB_PROFILE_LABEL = "com.adscanpro.web-profile"
VERSION_LABEL = "org.opencontainers.image.version"
REVISION_LABEL = "org.opencontainers.image.revision"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]{1,32})?$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")


class ReleaseSetError(ValueError):
    """A release-set document that cannot be trusted as written."""


def repository_for(component: str) -> str:
    """The registry repository (path under the host) of ``component``."""
    if component == COMPONENT_ENGINE:
        return PRO_ENGINE_REPOSITORY
    try:
        return PRO_WEB_REPOSITORIES[component]
    except KeyError:
        raise ReleaseSetError(f"unknown release-set component {component!r}") from None


def release_set_ref(host: str, version: str) -> str:
    """``<host>/adscan/pro-release:<version>``."""
    return f"{host}/{PRO_RELEASE_SET_REPOSITORY}:{version}"


@dataclass(frozen=True)
class ReleaseSet:
    """A validated release set: one version, the set's commit, one digest per component.

    ``component_commits``: each image's own build commit, when the document
    records it (sets published before 2026-12-07 do not).
    """

    version: str
    commit: str
    digests: Mapping[str, str]
    component_commits: Mapping[str, str] = field(default_factory=dict)

    def ref(self, host: str, component: str) -> str:
        """``<host>/<repository>@<digest>`` of one component."""
        return f"{host}/{repository_for(component)}@{self.digests[component]}"

    def refs(self, host: str) -> dict[str, str]:
        """Every component's digest reference, engine first."""
        return {component: self.ref(host, component) for component in RELEASE_SET_COMPONENTS}

    def document(self) -> dict[str, Any]:
        """The document this set was parsed from (canonical form)."""
        return build_release_set_document(self.version, self.commit, self.digests, self.component_commits)


def build_release_set_document(
    version: str,
    commit: str,
    digests: Mapping[str, str],
    component_commits: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The release-set document for ``version`` (validated before it is returned).

    Args:
        version: the product version every image of the set was built at.
        commit: the set's commit, the one every image is current for.
        digests: ``{component: "sha256:..."}`` for every component of
            :data:`RELEASE_SET_COMPONENTS`.
        component_commits: optional ``{component: commit}``, each image's own
            build commit (written as ``commit`` inside the component's entry).

    Raises:
        ReleaseSetError: a field is missing or malformed.
    """
    document = {
        "schema": RELEASE_SET_SCHEMA,
        "version": version,
        "commit": commit,
        "components": {
            component: {"repository": repository_for(component), "digest": digests.get(component, "")}
            for component in RELEASE_SET_COMPONENTS
        },
    }
    for component, own in (component_commits or {}).items():
        if component in document["components"] and own:
            document["components"][component]["commit"] = own
    parse_release_set_document(document)
    return document


def parse_release_set_document(document: Any, *, expected_version: str | None = None) -> ReleaseSet:
    """Validate a release-set document and return the set it names.

    Every component must be present, name exactly the repository this module
    assigns to it (a document cannot redirect a pull to another repository),
    and carry a ``sha256`` digest. ``expected_version``, when given, must equal
    the document's version.

    Raises:
        ReleaseSetError: the document is not a valid release set.
    """
    if not isinstance(document, Mapping):
        raise ReleaseSetError("the release set is not a JSON object")
    if document.get("schema") != RELEASE_SET_SCHEMA:
        raise ReleaseSetError(f"unsupported release-set schema {document.get('schema')!r}")
    version = document.get("version")
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        raise ReleaseSetError(f"invalid release-set version {version!r}")
    if expected_version is not None and version != expected_version:
        raise ReleaseSetError(f"the release set is for {version}, expected {expected_version}")
    commit = document.get("commit")
    if not isinstance(commit, str) or not _COMMIT_RE.fullmatch(commit):
        raise ReleaseSetError(f"invalid release-set commit {commit!r}")
    components = document.get("components")
    if not isinstance(components, Mapping) or set(components) != set(RELEASE_SET_COMPONENTS):
        raise ReleaseSetError(f"the release set must list exactly {', '.join(RELEASE_SET_COMPONENTS)}")
    digests: dict[str, str] = {}
    component_commits: dict[str, str] = {}
    for component in RELEASE_SET_COMPONENTS:
        entry = components[component]
        if not isinstance(entry, Mapping):
            raise ReleaseSetError(f"release-set component {component!r} is not an object")
        if entry.get("repository") != repository_for(component):
            raise ReleaseSetError(
                f"release-set component {component!r} names {entry.get('repository')!r}, "
                f"expected {repository_for(component)!r}"
            )
        digest = entry.get("digest")
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise ReleaseSetError(f"release-set component {component!r} has an invalid digest {digest!r}")
        digests[component] = digest
        own = entry.get("commit")
        if own is not None:
            if not isinstance(own, str) or not _COMMIT_RE.fullmatch(own):
                raise ReleaseSetError(f"release-set component {component!r} has an invalid commit {own!r}")
            component_commits[component] = own
    return ReleaseSet(version=version, commit=commit, digests=digests, component_commits=component_commits)


def encode_label(document: Mapping[str, Any]) -> str:
    """The value of :data:`RELEASE_SET_LABEL` for ``document``."""
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_label(value: str) -> dict[str, Any]:
    """The document carried by a :data:`RELEASE_SET_LABEL` value.

    Raises:
        ReleaseSetError: the label is empty or not base64 JSON.
    """
    text = (value or "").strip()
    if not text or text == "<no value>":
        raise ReleaseSetError("the release-set image carries no release-set label")
    try:
        data = json.loads(base64.b64decode(text, validate=True).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ReleaseSetError(f"the release-set label is not valid: {exc}") from None
    if not isinstance(data, dict):
        raise ReleaseSetError("the release-set label is not a JSON object")
    return data


__all__ = [
    "COMPONENT_ENGINE",
    "PRO_CHANNEL_TAG",
    "PRO_ENGINE_REPOSITORY",
    "PRO_RELEASE_SET_REPOSITORY",
    "PRO_REPOSITORIES",
    "PRO_WEB_COMPONENTS",
    "PRO_WEB_REPOSITORIES",
    "PRO_WEB_REPOSITORY_PREFIX",
    "RELEASE_SET_COMPONENTS",
    "RELEASE_SET_FILE",
    "RELEASE_SET_LABEL",
    "RELEASE_SET_SCHEMA",
    "REVISION_LABEL",
    "ReleaseSet",
    "ReleaseSetError",
    "VERSION_LABEL",
    "WEB_PROFILE_LABEL",
    "build_release_set_document",
    "decode_label",
    "encode_label",
    "parse_release_set_document",
    "release_set_ref",
    "repository_for",
]
