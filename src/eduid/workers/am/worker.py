import sys

from eduid.common.config.workers import AmConfig
from eduid.common.rpc.worker import get_worker_config
from eduid.userdb import AmDB
from eduid.workers.am.common import AmCelerySingleton

# This is the Celery worker's entrypoint module - should not be imported anywhere!
if "celery" not in sys.argv[0]:
    raise RuntimeError("Do not import the Celery worker entrypoint module")

app = AmCelerySingleton.celery

AmCelerySingleton.update_worker_config(get_worker_config("am", config_class=AmConfig))


def setup_indexes(db_uri: str) -> None:
    """
    Ensure that indexes in eduid.workers.am.attributes collection are correctly setup.
    To update an index add a new item in indexes and remove the previous version.
    """
    indexes = {
        # 'index-name': {'key': [('key', 1)], 'param1': True, 'param2': False}
        # http://docs.mongodb.org/manual/reference/method/db.collection.ensureIndex/
        "mail-index-v2": {"key": [("mail", 1)], "unique": True, "sparse": True},
        "eppn-index-v1": {"key": [("eduPersonPrincipalName", 1)], "unique": True},
        "mailAliases-index-v1": {"key": [("mailAliases.email", 1), ("mailAliases.verified", 1)]},
        # lookups by identity, see UserDB.get_users_by_identity: national identity number, eIDAS PRID and
        # Freja eID user id
        "identities-number-index-v1": {"key": [("identities.number", 1)]},
        "identities-prid-index-v1": {"key": [("identities.prid", 1)], "sparse": True},
        "identities-user-id-index-v1": {"key": [("identities.user_id", 1)], "sparse": True},
    }
    userdb = AmDB(db_uri)
    userdb.setup_indexes(indexes)
    userdb.close()


if AmCelerySingleton.worker_config.mongo_uri:
    # TODO: Try and move this to the userdb AmDb init instead - only run if writes are allowed?
    setup_indexes(AmCelerySingleton.worker_config.mongo_uri)
