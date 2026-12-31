"""ThreatLens — FastAPI Dataset Ingestion & Out-of-Core Feature Hashing Routes."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from backend.services.dataset import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
    create_upload_target,
    delete_dataset,
    get_dataset_max_bytes,
    get_dataset_status,
    get_dataset_summary,
    list_datasets,
    process_dataset,
    register_uploaded_dataset,
)
from ml.hashing import ALLOWED_HASH_DIMENSIONS, HASH_DIMENSIONS

router = APIRouter(prefix="/datasets", tags=["datasets"])

_UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MB streaming writes


class ProcessDatasetRequest(BaseModel):
    chunk_size: int = Field(default=DEFAULT_CHUNK_SIZE, ge=MIN_CHUNK_SIZE, le=MAX_CHUNK_SIZE)
    hash_dimensions: int = Field(default=HASH_DIMENSIONS)
    extract_features: bool = True
    run_async: bool = True


@router.post("/upload")
async def upload_dataset(file: UploadFile = File(...)):
    """Stream an uploaded CSV, JSONL, or TXT dataset safely to confined disk storage."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing dataset filename.")

    try:
        _, target_path = create_upload_target(file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    max_bytes = get_dataset_max_bytes()
    total_bytes = 0
    try:
        with target_path.open("wb") as out:
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ValueError(f"Uploaded file exceeds maximum allowed size.")
                out.write(chunk)
        return register_uploaded_dataset(file.filename, target_path, total_bytes)
    except ValueError as exc:
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Failed to store uploaded dataset.") from exc
    finally:
        await file.close()


@router.post("/{dataset_id}/process")
async def start_dataset_processing(
    dataset_id: str,
    req: ProcessDatasetRequest,
    background_tasks: BackgroundTasks,
):
    """Trigger incremental chunked processing and out-of-core feature hashing."""
    if req.hash_dimensions not in ALLOWED_HASH_DIMENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"hash_dimensions must be one of {ALLOWED_HASH_DIMENSIONS}.",
        )
    try:
        status = get_dataset_status(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc

    if status["status"] == "processing":
        raise HTTPException(status_code=409, detail="Dataset is already processing.")

    if req.run_async:
        background_tasks.add_task(
            process_dataset,
            dataset_id,
            req.chunk_size,
            req.hash_dimensions,
            req.extract_features,
        )
        return {"dataset_id": dataset_id, "status": "queued", "chunk_size": req.chunk_size}

    try:
        return process_dataset(
            dataset_id,
            chunk_size=req.chunk_size,
            hash_dimensions=req.hash_dimensions,
            extract_features_flag=req.extract_features,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{dataset_id}/status")
async def dataset_status(dataset_id: str):
    try:
        return get_dataset_status(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc


@router.get("/{dataset_id}/summary")
async def dataset_summary(dataset_id: str):
    try:
        return get_dataset_summary(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Dataset not found.") from exc


@router.get("")
async def get_dataset_history():
    return list_datasets()


@router.delete("/{dataset_id}")
async def remove_dataset(dataset_id: str):
    try:
        deleted = delete_dataset(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Dataset not found.")
    return {"deleted": True, "dataset_id": dataset_id}
