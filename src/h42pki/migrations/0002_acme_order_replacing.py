from tortoise import migrations
from tortoise.migrations import operations as ops
from tortoise import fields


async def fill_replacing(apps, schema_editor):
    """B61: the most recent order that is not invalid holds the certificate it replaces."""
    AcmeOrder = apps.get_model("models", "AcmeOrder")
    held = set()
    orders = (
        await AcmeOrder.filter(replaces_id__isnull=False)
        .exclude(status="invalid")
        .order_by("-created_at")
    )
    for order in orders:
        certificate = str(order.replaces_id)
        if certificate in held:  # an older duplicate, possible before B61: left unset
            continue
        held.add(certificate)
        await AcmeOrder.filter(id=order.id).update(replacing=certificate)


class Migration(migrations.Migration):
    dependencies = [('models', '0001_initial')]

    initial = False

    operations = [
        ops.AddField(
            model_name='AcmeOrder',
            name='replacing',
            field=fields.CharField(null=True, unique=True, max_length=36),
        ),
        ops.RunPython(fill_replacing),
    ]
