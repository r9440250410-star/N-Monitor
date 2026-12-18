"""
OCI Oracle Service's Collector for N-Monitor:
  - OCI Functions (Applications, Functions, Monitoring metrics)
  - OCI Container Registry / OCIR (Repositories, Images & Tags)
  - OCI Streaming (Stream Pools, Streams, Connect Harnesses, Monitoring metrics)
  - OCI Queue (Queues, Consumer Groups, Monitoring metrics)
Strictly NO MOCK DATA: collects live resources and OCI Monitoring metrics via official OCI Python SDK.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import oci

from oci_collector import (
    _list_compartments,
    _list_subscribed_regions,
    _safe_list_all,
    _serialize_dt,
    build_oci_config,
)


def _fetch_metric_latest(
    mon_client: oci.monitoring.MonitoringClient,
    compartment_id: str,
    namespace: str,
    metric_name: str,
    dim_key: str,
    dim_val: str,
    stat: str = "mean",
    lookback_minutes: int = 60,
) -> Optional[float]:
    try:
        end_t = datetime.now(timezone.utc)
        start_t = end_t - timedelta(minutes=lookback_minutes)
        query = f'{metric_name}[5m]{{{dim_key} = "{dim_val}"}}.{stat}()'
        details = oci.monitoring.models.SummarizeMetricsDataDetails(
            namespace=namespace,
            query=query,
            start_time=start_t,
            end_time=end_t,
            resolution="5m",
        )
        res = mon_client.summarize_metrics_data(
            compartment_id=compartment_id,
            summarize_metrics_data_details=details,
        ).data
        if not res:
            return None
        pts = getattr(res[0], "aggregated_datapoints", None) or []
        if not pts:
            return None
        val = getattr(pts[-1], "value", None)
        return round(float(val), 2) if val is not None else None
    except Exception:
        return None


def sync_tenancy_oracle_services(tenancy: dict) -> Dict[str, Any]:
    base_config = build_oci_config(tenancy)
    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    functions_apps: List[dict] = []
    container_instances: List[dict] = []
    ocir_repos: List[dict] = []
    artifact_repos: List[dict] = []
    stream_pools: List[dict] = []
    streams: List[dict] = []
    kafka_connect_configs: List[dict] = []
    connectors: List[dict] = []
    queues: List[dict] = []

    for region in regions:
        reg_cfg = build_oci_config(tenancy, region_override=region)
        vcn_client = oci.core.VirtualNetworkClient(reg_cfg)
        mon_client = oci.monitoring.MonitoringClient(reg_cfg)
        fn_client = oci.functions.FunctionsManagementClient(reg_cfg)
        ci_client = oci.container_instances.ContainerInstanceClient(reg_cfg)
        art_client = oci.artifacts.ArtifactsClient(reg_cfg)
        str_client = oci.streaming.StreamAdminClient(reg_cfg)
        sch_client = oci.sch.ServiceConnectorClient(reg_cfg)
        q_client = oci.queue.QueueAdminClient(reg_cfg)

        # Network lookup maps
        vcn_map: Dict[str, str] = {}
        sub_map: Dict[str, dict] = {}
        nsg_map: Dict[str, str] = {}
        for cid in compartments:
            try:
                for v in _safe_list_all(vcn_client.list_vcns, compartment_id=cid):
                    vcn_map[v.id] = getattr(v, "display_name", "") or v.id
            except Exception:
                pass
            try:
                for s in _safe_list_all(vcn_client.list_subnets, compartment_id=cid):
                    sub_map[s.id] = {
                        "name": getattr(s, "display_name", "") or s.id,
                        "vcn_id": getattr(s, "vcn_id", "") or "",
                    }
            except Exception:
                pass
            try:
                for n in _safe_list_all(vcn_client.list_network_security_groups, compartment_id=cid):
                    nsg_map[n.id] = getattr(n, "display_name", "") or n.id
            except Exception:
                pass

        for cid, cname in compartments.items():
            # ------------------------------------------------------------------
            # 1. OCI Functions (Applications + Functions)
            # ------------------------------------------------------------------
            try:
                apps = _safe_list_all(fn_client.list_applications, compartment_id=cid)
            except Exception:
                apps = []
            for app_sum in apps:
                try:
                    app = fn_client.get_application(application_id=app_sum.id).data
                except Exception:
                    app = app_sum
                sub_ids = list(getattr(app, "subnet_ids", None) or [])
                nsg_ids = list(getattr(app, "network_security_group_ids", None) or [])
                sub_names = [sub_map.get(sid, {}).get("name", sid) for sid in sub_ids]
                vcn_names = list({vcn_map.get(sub_map.get(sid, {}).get("vcn_id", ""), "-") for sid in sub_ids if sub_map.get(sid, {}).get("vcn_id")})
                fn_list: List[dict] = []
                try:
                    for f_sum in _safe_list_all(fn_client.list_functions, application_id=app.id):
                        try:
                            fn = fn_client.get_function(function_id=f_sum.id).data
                        except Exception:
                            fn = f_sum
                        inv_cnt = _fetch_metric_latest(mon_client, cid, "oci_faas", "FunctionInvocationCount", "resourceId", fn.id, stat="sum")
                        err_cnt = _fetch_metric_latest(mon_client, cid, "oci_faas", "FunctionResponseErrors", "resourceId", fn.id, stat="sum")
                        thr_cnt = _fetch_metric_latest(mon_client, cid, "oci_faas", "FunctionsThrottledCount", "resourceId", fn.id, stat="sum")
                        dur_ms = _fetch_metric_latest(mon_client, cid, "oci_faas", "FunctionExecutionDuration", "resourceId", fn.id, stat="mean")
                        fn_list.append({
                            "id": fn.id,
                            "display_name": getattr(fn, "display_name", "") or fn.id,
                            "image": getattr(fn, "image", "-") or "-",
                            "image_digest": getattr(fn, "image_digest", "-") or "-",
                            "memory_in_mbs": getattr(fn, "memory_in_mbs", None),
                            "timeout_in_seconds": getattr(fn, "timeout_in_seconds", None),
                            "shape": getattr(fn, "shape", "-") or "-",
                            "invoke_endpoint": getattr(fn, "invoke_endpoint", "-") or "-",
                            "lifecycle_state": getattr(fn, "lifecycle_state", "-") or "-",
                            "time_created": _serialize_dt(getattr(fn, "time_created", None)),
                            "time_updated": _serialize_dt(getattr(fn, "time_updated", None)),
                            "invocations": inv_cnt,
                            "errors": err_cnt,
                            "throttles": thr_cnt,
                            "duration_ms": dur_ms,
                            "freeform_tags": dict(getattr(fn, "freeform_tags", None) or {}),
                            "defined_tags": dict(getattr(fn, "defined_tags", None) or {}),
                        })
                except Exception:
                    pass
                tc = getattr(app, "trace_config", None)
                functions_apps.append({
                    "id": app.id,
                    "display_name": getattr(app, "display_name", "") or app.id,
                    "shape": getattr(app, "shape", "-") or "-",
                    "lifecycle_state": getattr(app, "lifecycle_state", "-") or "-",
                    "vcn_names": vcn_names or ["-"],
                    "subnet_names": sub_names,
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "syslog_url": getattr(app, "syslog_url", "") or "-",
                    "trace_enabled": bool(getattr(tc, "is_enabled", False)) if tc else False,
                    "functions": fn_list,
                    "functions_count": len(fn_list),
                    "freeform_tags": dict(getattr(app, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(app, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(app, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # ------------------------------------------------------------------
            # 2. Container Registry (OCIR)
            # ------------------------------------------------------------------
            try:
                repos = _safe_list_all(art_client.list_container_repositories, compartment_id=cid)
            except Exception:
                repos = []
            for r_sum in repos:
                try:
                    repo = art_client.get_container_repository(repository_id=r_sum.id).data
                except Exception:
                    repo = r_sum
                imgs: List[dict] = []
                try:
                    for im in _safe_list_all(art_client.list_container_images, compartment_id=cid, repository_id=repo.id):
                        imgs.append({
                            "id": im.id,
                            "display_name": getattr(im, "display_name", "") or im.id,
                            "version": getattr(im, "version", "-") or "-",
                            "digest": getattr(im, "digest", "-") or "-",
                            "size_mb": round(float(getattr(im, "size_in_bytes", 0) or 0) / (1024 * 1024), 2),
                            "layers_count": len(getattr(im, "layers", None) or []),
                            "lifecycle_state": getattr(im, "lifecycle_state", "-") or "-",
                            "time_created": _serialize_dt(getattr(im, "time_created", None)),
                            "time_last_pulled": _serialize_dt(getattr(im, "time_last_pulled", None)),
                        })
                except Exception:
                    pass
                ocir_repos.append({
                    "id": repo.id,
                    "display_name": getattr(repo, "display_name", "") or repo.id,
                    "is_public": bool(getattr(repo, "is_public", False)),
                    "is_immutable": bool(getattr(repo, "is_immutable", False)),
                    "image_count": getattr(repo, "image_count", len(imgs)) or len(imgs),
                    "billable_size_in_gbs": getattr(repo, "billable_size_in_gbs", 0) or 0,
                    "layer_count": getattr(repo, "layer_count", 0) or 0,
                    "lifecycle_state": getattr(repo, "lifecycle_state", "-") or "-",
                    "images": imgs,
                    "freeform_tags": dict(getattr(repo, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(repo, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(repo, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # ------------------------------------------------------------------
            # 2b. Container Instances
            # ------------------------------------------------------------------
            try:
                ci_list = _safe_list_all(ci_client.list_container_instances, compartment_id=cid)
            except Exception:
                ci_list = []
            for ci_sum in ci_list:
                try:
                    ci = ci_client.get_container_instance(container_instance_id=ci_sum.id).data
                except Exception:
                    ci = ci_sum
                sc = getattr(ci, "shape_config", None)
                containers = []
                for ct in (getattr(ci, "containers", None) or []):
                    ct_id = getattr(ct, "container_id", "") or ""
                    ct_full = None
                    if ct_id:
                        try:
                            ct_full = ci_client.get_container(container_id=ct_id).data
                        except Exception:
                            ct_full = None
                    rc = getattr(ct_full, "resource_config", None) if ct_full else None
                    containers.append({
                        "id": ct_id,
                        "display_name": (getattr(ct_full, "display_name", None) if ct_full else None) or getattr(ct, "display_name", "") or "-",
                        "image_url": getattr(ct_full, "image_url", "-") if ct_full else "-",
                        "lifecycle_state": getattr(ct_full, "lifecycle_state", "-") if ct_full else "-",
                        "exit_code": getattr(ct_full, "exit_code", None) if ct_full else None,
                        "restart_count": getattr(ct_full, "container_restart_attempt_count", 0) if ct_full else 0,
                        "vcpus_limit": getattr(rc, "vcpus_limit", None) if rc else None,
                        "memory_limit_in_gbs": getattr(rc, "memory_limit_in_gbs", None) if rc else None,
                        "time_created": _serialize_dt(getattr(ct_full, "time_created", None)) if ct_full else "",
                    })
                vnics = []
                for vn in (getattr(ci, "vnics", None) or []):
                    sid = getattr(vn, "subnet_id", "") or ""
                    vnics.append({
                        "vnic_id": getattr(vn, "vnic_id", "") or "",
                        "subnet_name": sub_map.get(sid, {}).get("name", sid or "-"),
                    })
                ci_cpu = _fetch_metric_latest(mon_client, cid, "oci_container_instances", "CpuUtilization", "resourceId", ci.id, stat="mean")
                ci_mem = _fetch_metric_latest(mon_client, cid, "oci_container_instances", "MemoryUtilization", "resourceId", ci.id, stat="mean")
                container_instances.append({
                    "id": ci.id,
                    "display_name": getattr(ci, "display_name", "") or ci.id,
                    "shape": getattr(ci, "shape", "-") or "-",
                    "ocpus": getattr(sc, "ocpus", None) if sc else None,
                    "memory_in_gbs": getattr(sc, "memory_in_gbs", None) if sc else None,
                    "cpu_percent": ci_cpu,
                    "memory_percent": ci_mem,
                    "availability_domain": getattr(ci, "availability_domain", "-") or "-",
                    "fault_domain": getattr(ci, "fault_domain", "-") or "-",
                    "container_count": getattr(ci, "container_count", len(containers)) or len(containers),
                    "containers": containers,
                    "vnics": vnics,
                    "lifecycle_state": getattr(ci, "lifecycle_state", "-") or "-",
                    "freeform_tags": dict(getattr(ci, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(ci, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(ci, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # ------------------------------------------------------------------
            # 2c. Artifact Registry (Generic Repositories & Artifacts)
            # ------------------------------------------------------------------
            try:
                ar_list = _safe_list_all(art_client.list_repositories, compartment_id=cid)
            except Exception:
                ar_list = []
            for ar_sum in ar_list:
                try:
                    ar = art_client.get_repository(repository_id=ar_sum.id).data
                except Exception:
                    ar = ar_sum
                arts: List[dict] = []
                try:
                    for ga in _safe_list_all(art_client.list_generic_artifacts, compartment_id=cid, repository_id=ar.id):
                        arts.append({
                            "id": ga.id,
                            "display_name": getattr(ga, "display_name", "") or ga.id,
                            "artifact_path": getattr(ga, "artifact_path", "-") or "-",
                            "version": getattr(ga, "version", "-") or "-",
                            "size_in_bytes": getattr(ga, "size_in_bytes", 0) or 0,
                            "sha256": getattr(ga, "sha256", "-") or "-",
                            "lifecycle_state": getattr(ga, "lifecycle_state", "-") or "-",
                            "time_created": _serialize_dt(getattr(ga, "time_created", None)),
                        })
                except Exception:
                    pass
                artifact_repos.append({
                    "id": ar.id,
                    "display_name": getattr(ar, "display_name", "") or ar.id,
                    "repository_type": getattr(ar, "repository_type", "GENERIC") or "GENERIC",
                    "is_immutable": bool(getattr(ar, "is_immutable", False)),
                    "description": getattr(ar, "description", "") or "",
                    "artifacts": arts,
                    "artifacts_count": len(arts),
                    "lifecycle_state": getattr(ar, "lifecycle_state", "-") or "-",
                    "freeform_tags": dict(getattr(ar, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(ar, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(ar, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # ------------------------------------------------------------------
            # 3. OCI Streaming (Stream Pools & Streams)
            # ------------------------------------------------------------------
            pool_name_map: Dict[str, str] = {}
            try:
                pools = _safe_list_all(str_client.list_stream_pools, compartment_id=cid)
            except Exception:
                pools = []
            for p_sum in pools:
                try:
                    sp = str_client.get_stream_pool(stream_pool_id=p_sum.id).data
                except Exception:
                    sp = p_sum
                pool_name_map[sp.id] = getattr(sp, "name", "") or sp.id
                ks = getattr(sp, "kafka_settings", None)
                pes = getattr(sp, "private_endpoint_settings", None)
                pe_sub_id = getattr(pes, "subnet_id", "") if pes else ""
                pe_sub_info = sub_map.get(pe_sub_id, {})
                pe_nsg_ids = list(getattr(pes, "nsg_ids", None) or []) if pes else []
                stream_pools.append({
                    "id": sp.id,
                    "display_name": getattr(sp, "name", "") or sp.id,
                    "lifecycle_state": getattr(sp, "lifecycle_state", "-") or "-",
                    "is_private": bool(getattr(sp, "is_private", False)),
                    "endpoint_fqdn": getattr(sp, "endpoint_fqdn", "-") or "-",
                    "kafka_bootstrap": getattr(ks, "bootstrap_servers", "-") if ks else "-",
                    "kafka_auto_create": bool(getattr(ks, "auto_create_topics_enable", False)) if ks else False,
                    "kafka_log_retention_hours": getattr(ks, "log_retention_hours", None) if ks else None,
                    "kafka_num_partitions": getattr(ks, "num_partitions", None) if ks else None,
                    "private_ip": getattr(pes, "private_endpoint_ip", "-") if pes else "-",
                    "vcn_name": vcn_map.get(pe_sub_info.get("vcn_id", ""), "-"),
                    "subnet_name": pe_sub_info.get("name", "-") if pe_sub_id else "-",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in pe_nsg_ids],
                    "freeform_tags": dict(getattr(sp, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(sp, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(sp, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            try:
                st_list = _safe_list_all(str_client.list_streams, compartment_id=cid)
            except Exception:
                st_list = []
            for s_sum in st_list:
                try:
                    st = str_client.get_stream(stream_id=s_sum.id).data
                except Exception:
                    st = s_sum
                sp_id = getattr(st, "stream_pool_id", "") or ""
                parts = int(getattr(st, "partitions", 0) or 0)
                put_cnt = _fetch_metric_latest(mon_client, cid, "oci_streaming", "PutMessagesCount", "resourceId", st.id, stat="sum")
                get_cnt = _fetch_metric_latest(mon_client, cid, "oci_streaming", "GetMessagesCount", "resourceId", st.id, stat="sum")
                put_fail = _fetch_metric_latest(mon_client, cid, "oci_streaming", "PutMessagesFailure", "resourceId", st.id, stat="sum")
                get_fail = _fetch_metric_latest(mon_client, cid, "oci_streaming", "GetMessagesFailure", "resourceId", st.id, stat="sum")
                put_thr = _fetch_metric_latest(mon_client, cid, "oci_streaming", "PutMessagesThrottled", "resourceId", st.id, stat="sum")
                streams.append({
                    "id": st.id,
                    "display_name": getattr(st, "name", "") or st.id,
                    "stream_pool_id": sp_id,
                    "stream_pool_name": pool_name_map.get(sp_id, sp_id or "-"),
                    "partitions": parts,
                    "read_throughput_mbps": parts * 2,
                    "write_throughput_mbps": parts * 1,
                    "retention_in_hours": getattr(st, "retention_in_hours", 0) or 0,
                    "messages_endpoint": getattr(st, "messages_endpoint", "-") or "-",
                    "lifecycle_state": getattr(st, "lifecycle_state", "-") or "-",
                    "put_messages": put_cnt,
                    "get_messages": get_cnt,
                    "put_failures": put_fail,
                    "get_failures": get_fail,
                    "put_throttled": put_thr,
                    "freeform_tags": dict(getattr(st, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(st, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(st, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # 3b. Kafka Connect Configurations (Connect Harnesses)
            try:
                ch_list = _safe_list_all(str_client.list_connect_harnesses, compartment_id=cid)
            except Exception:
                ch_list = []
            for ch_sum in ch_list:
                try:
                    ch = str_client.get_connect_harness(connect_harness_id=ch_sum.id).data
                except Exception:
                    ch = ch_sum
                kafka_connect_configs.append({
                    "id": ch.id,
                    "display_name": getattr(ch, "name", "") or ch.id,
                    "lifecycle_state": getattr(ch, "lifecycle_state", "-") or "-",
                    "lifecycle_details": getattr(ch, "lifecycle_details", "") or "",
                    "freeform_tags": dict(getattr(ch, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(ch, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(ch, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # 3c. Service Connector Hub (Connectors)
            try:
                sc_list = _safe_list_all(sch_client.list_service_connectors, compartment_id=cid)
            except Exception:
                sc_list = []
            for sc_sum in sc_list:
                try:
                    sc = sch_client.get_service_connector(service_connector_id=sc_sum.id).data
                except Exception:
                    sc = sc_sum
                src = getattr(sc, "source", None)
                tgt = getattr(sc, "target", None)
                tasks = list(getattr(sc, "tasks", None) or [])
                connectors.append({
                    "id": sc.id,
                    "display_name": getattr(sc, "display_name", "") or sc.id,
                    "description": getattr(sc, "description", "") or "",
                    "source_kind": getattr(src, "kind", "-") if src else "-",
                    "target_kind": getattr(tgt, "kind", "-") if tgt else "-",
                    "tasks_count": len(tasks),
                    "lifecycle_state": getattr(sc, "lifecycle_state", "-") or "-",
                    "lifecycle_details": getattr(sc, "lifecycle_details", "") or "",
                    "freeform_tags": dict(getattr(sc, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(sc, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(sc, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            # ------------------------------------------------------------------
            # 4. OCI Queue
            # ------------------------------------------------------------------
            try:
                q_items = getattr(q_client.list_queues(compartment_id=cid).data, "items", None) or []
            except Exception:
                q_items = []
            for q_sum in q_items:
                try:
                    qf = q_client.get_queue(queue_id=q_sum.id).data
                except Exception:
                    qf = q_sum
                cgs: List[dict] = []
                try:
                    cg_items = getattr(q_client.list_consumer_groups(queue_id=qf.id).data, "items", None) or []
                    for cg in cg_items:
                        cgs.append({
                            "id": cg.id,
                            "display_name": getattr(cg, "display_name", "") or cg.id,
                            "filter": getattr(cg, "filter", "-") or "-",
                            "dead_letter_queue_delivery_count": getattr(cg, "dead_letter_queue_delivery_count", None),
                            "lifecycle_state": getattr(cg, "lifecycle_state", "-") or "-",
                            "time_created": _serialize_dt(getattr(cg, "time_created", None)),
                        })
                except Exception:
                    pass
                vis_msgs = _fetch_metric_latest(mon_client, cid, "oci_queue", "VisibleMessages", "resourceId", qf.id, stat="mean")
                inf_msgs = _fetch_metric_latest(mon_client, cid, "oci_queue", "InFlightMessages", "resourceId", qf.id, stat="mean")
                dlq_msgs = _fetch_metric_latest(mon_client, cid, "oci_queue", "MessagesInDeadLetterQueue", "resourceId", qf.id, stat="mean")
                put_q = _fetch_metric_latest(mon_client, cid, "oci_queue", "PutMessagesCount", "resourceId", qf.id, stat="sum")
                get_q = _fetch_metric_latest(mon_client, cid, "oci_queue", "GetMessagesCount", "resourceId", qf.id, stat="sum")
                q_channels: List[str] = []
                q_stats_main: dict = {}
                q_stats_dlq: dict = {}
                q_ep = getattr(qf, "messages_endpoint", "") or ""
                if q_ep:
                    try:
                        q_data_cl = oci.queue.QueueClient(reg_cfg, service_endpoint=q_ep)
                        try:
                            ch_items = getattr(q_data_cl.list_channels(queue_id=qf.id).data, "items", None) or []
                            q_channels = [str(x) for x in ch_items]
                        except Exception:
                            pass
                        try:
                            st_data = q_data_cl.get_stats(queue_id=qf.id).data
                            qm = getattr(st_data, "queue", None)
                            dm = getattr(st_data, "dlq", None)
                            if qm:
                                q_stats_main = {
                                    "visible_messages": getattr(qm, "visible_messages", 0),
                                    "in_flight_messages": getattr(qm, "in_flight_messages", 0),
                                    "size_in_bytes": getattr(qm, "size_in_bytes", 0),
                                }
                            if dm:
                                q_stats_dlq = {
                                    "visible_messages": getattr(dm, "visible_messages", 0),
                                    "in_flight_messages": getattr(dm, "in_flight_messages", 0),
                                    "size_in_bytes": getattr(dm, "size_in_bytes", 0),
                                }
                        except Exception:
                            pass
                    except Exception:
                        pass
                queues.append({
                    "id": qf.id,
                    "display_name": getattr(qf, "display_name", "") or qf.id,
                    "messages_endpoint": q_ep or "-",
                    "retention_in_seconds": getattr(qf, "retention_in_seconds", None),
                    "visibility_in_seconds": getattr(qf, "visibility_in_seconds", None),
                    "timeout_in_seconds": getattr(qf, "timeout_in_seconds", None),
                    "dead_letter_queue_delivery_count": getattr(qf, "dead_letter_queue_delivery_count", None),
                    "channel_consumption_limit": getattr(qf, "channel_consumption_limit", None),
                    "custom_encryption_key_id": getattr(qf, "custom_encryption_key_id", None) or "",
                    "lifecycle_state": getattr(qf, "lifecycle_state", "-") or "-",
                    "channels": q_channels,
                    "channels_count": len(q_channels),
                    "stats_queue": q_stats_main,
                    "stats_dlq": q_stats_dlq,
                    "consumer_groups": cgs,
                    "consumer_groups_count": len(cgs),
                    "visible_messages": q_stats_main.get("visible_messages") if q_stats_main else vis_msgs,
                    "in_flight_messages": q_stats_main.get("in_flight_messages") if q_stats_main else inf_msgs,
                    "dlq_messages": q_stats_dlq.get("visible_messages") if q_stats_dlq else dlq_msgs,
                    "put_messages": put_q,
                    "get_messages": get_q,
                    "freeform_tags": dict(getattr(qf, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(qf, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(qf, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

    return {
        "regions": regions,
        "functions_apps": functions_apps,
        "container_instances": container_instances,
        "ocir_repos": ocir_repos,
        "artifact_repos": artifact_repos,
        "stream_pools": stream_pools,
        "streams": streams,
        "kafka_connect_configs": kafka_connect_configs,
        "connectors": connectors,
        "queues": queues,
    }
