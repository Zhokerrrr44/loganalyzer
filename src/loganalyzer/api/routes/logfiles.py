from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Query,
    Response,
    UploadFile,
    status,
)

from loganalyzer.api.deps import ContainerDep, CurrentUser, PageParams
from loganalyzer.api.errors import responses
from loganalyzer.api.schemas import (
    AnalyzeOut,
    FileReportOut,
    LogFileOut,
    PageOut,
    page_of,
)

router = APIRouter(prefix="/api/v1/logfiles", tags=["logfiles"])

CHUNK = 1024 * 1024


async def _chunks(upload: UploadFile) -> AsyncIterator[bytes]:
    while chunk := await upload.read(CHUNK):
        yield chunk


@router.post(
    "",
    response_model=LogFileOut,
    status_code=status.HTTP_201_CREATED,
    responses=responses(
        401, 413, 422, ok_200="Файл з таким вмістом уже завантажено"
    ),
    summary="Завантаження файлу журналу access.log",
)
async def upload(
    file: UploadFile,
    user: CurrentUser,
    c: ContainerDep,
    response: Response,
    background: BackgroundTasks,
    wait: Annotated[bool, Query(description="Обробити до відповіді")] = False,
) -> LogFileOut:
    """Файл зберігається потоково, обробка запускається у фоні.

    Повторне завантаження того самого вмісту (SHA-256) повертає наявний запис
    з кодом 200 і не створює нових інцидентів.
    """
    name = (file.filename or "access.log").rsplit("/", 1)[-1][:255]
    stored = await c.storage.store(
        _chunks(file), name, c.settings.max_upload_mb * 1024 * 1024
    )
    lf, created = c.ingestion.register(user, stored, name)
    if not created:
        response.status_code = status.HTTP_200_OK
        return LogFileOut.of(lf)
    response.headers["Location"] = f"/api/v1/logfiles/{lf.id}"
    if wait:
        return LogFileOut.of(c.ingestion.process(lf.id).logfile)
    background.add_task(c.ingestion.process, lf.id)
    return LogFileOut.of(lf)


@router.get(
    "",
    response_model=PageOut[LogFileOut],
    responses=responses(401, 422),
    summary="Перелік файлів журналу",
)
def list_logfiles(
    user: CurrentUser, c: ContainerDep, p: PageParams
) -> PageOut[LogFileOut]:
    """Користувач бачить власні файли, адміністратор — усі."""
    return page_of(
        c.logfiles.list_page(user, p.page, p.page_size), LogFileOut.of
    )


@router.get(
    "/{logfile_id}",
    response_model=LogFileOut,
    responses=responses(401, 404),
    summary="Файл за ідентифікатором",
)
def get_logfile(
    logfile_id: int, user: CurrentUser, c: ContainerDep
) -> LogFileOut:
    return LogFileOut.of(c.logfiles.get(user, logfile_id))


@router.delete(
    "/{logfile_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=responses(401, 404),
    summary="Видалення файлу",
)
def delete_logfile(
    logfile_id: int, user: CurrentUser, c: ContainerDep
) -> None:
    c.logfiles.delete(user, logfile_id)


@router.post(
    "/{logfile_id}/analyze",
    response_model=AnalyzeOut,
    responses=responses(401, 404, 409),
    summary="Повторний аналіз файлу правилами",
)
def analyze(logfile_id: int, user: CurrentUser, c: ContainerDep) -> AnalyzeOut:
    """Повторно застосовує активні правила; дублі інцидентів не створюються."""
    created = c.ingestion.reanalyze(user, logfile_id)
    return AnalyzeOut(logfile_id=logfile_id, incidents_created=created)


@router.get(
    "/{logfile_id}/report",
    response_model=FileReportOut,
    responses=responses(401, 404),
    summary="Звіт за файлом",
)
def report(
    logfile_id: int, user: CurrentUser, c: ContainerDep
) -> FileReportOut:
    """Звіт за файлом: коди станів, найповільніші шляхи, пікові хвилини."""
    return FileReportOut.of(c.reports.file_report(user, logfile_id))
