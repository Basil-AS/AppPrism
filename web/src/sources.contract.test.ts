import type { ArtifactSummary } from "./catalog";
import type { FdroidDownloadResult } from "./sources";

// Keep the source download summary structurally compatible with library rows.
const downloadedArtifact: ArtifactSummary = {} as FdroidDownloadResult;
void downloadedArtifact;
