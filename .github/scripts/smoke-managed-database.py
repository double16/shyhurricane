"""Run one phase of a disposable native database upgrade check."""

import argparse
import os
from contextlib import closing

from neo4j import GraphDatabase
from qdrant_client import QdrantClient, models

from shyhurricane.native_databases import native_databases


def smoke(database, root, seed):
    os.environ.pop("NEO4J" if database == "neo4j" else "QDRANT", None)
    with native_databases(root, neo4j=database == "neo4j", qdrant=database == "qdrant"):
        if database == "neo4j":
            with GraphDatabase.driver(os.environ["NEO4J"]) as driver:
                if seed:
                    driver.execute_query("CREATE (:UpgradeSmoke {value: 42})")
                result = driver.execute_query("MATCH (n:UpgradeSmoke) RETURN n.value AS value")
                if [record["value"] for record in result.records] != [42]:
                    raise RuntimeError("Neo4j upgrade smoke data could not be read")
        else:
            with closing(QdrantClient(url="http://" + os.environ["QDRANT"])) as client:
                if seed:
                    client.create_collection("upgrade_smoke", vectors_config=models.VectorParams(
                        size=2, distance=models.Distance.COSINE,
                    ))
                    client.upsert("upgrade_smoke", [models.PointStruct(
                        id=1, vector=[1.0, 0.0], payload={"value": 42},
                    )], wait=True)
                points = client.retrieve("upgrade_smoke", [1])
                if len(points) != 1 or points[0].payload != {"value": 42}:
                    raise RuntimeError("Qdrant upgrade smoke data could not be read")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", choices=("neo4j", "qdrant"))
    parser.add_argument("data_dir")
    parser.add_argument("--seed", action="store_true")
    args = parser.parse_args()
    smoke(args.database, args.data_dir, args.seed)
