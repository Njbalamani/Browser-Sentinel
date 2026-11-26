import uuid

from celery import shared_task

from apps.analysis.models import ScanHistory

try:
    from apps.analysis.services.engine import analyze_package
except Exception:
    analyze_package = None


@shared_task(bind=True, max_retries=2, name="apps.analysis.tasks.analyze_package_task")
def analyze_package_task(self, package_id, history_id=None):
    analyzer = analyze_package
    if analyzer is None:
        from apps.analysis.services.engine import analyze_package as analyzer

    task_id = str(self.request.id or uuid.uuid4())
    if history_id:
        ScanHistory.objects.filter(pk=history_id).update(
            task_id=task_id,
            status=ScanHistory.Status.QUEUED,
            progress=0,
            stage="queued",
            error="",
        )

    def report_progress(value, stage):
        if history_id:
            ScanHistory.objects.filter(pk=history_id).update(progress=value, stage=stage)

    try:
        version = analyzer(
            package_id,
            history_id=history_id,
            progress_callback=report_progress,
        )
    except Exception as exc:
        raise self.retry(exc=exc, countdown=5) from exc

    return str(version.id)
