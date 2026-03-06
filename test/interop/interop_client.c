/*
 * open62541 interop client — exercises OPC UA service set against an arbitrary server.
 *
 * Usage: interop_client <opc.tcp://host:port> [--encrypted <cert> <key> <trust>]
 *
 * Prints tagged results to stdout for parsing by the Elixir test harness.
 * Exit code 0 = all tests passed, non-zero = failures.
 */

#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_subscriptions.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/plugin/securitypolicy.h>
#include <open62541/plugin/securitypolicy_default.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

static void signal_handler(int sig) {
    const char *name = "UNKNOWN";
    switch(sig) {
        case SIGSEGV: name = "SIGSEGV"; break;
        case SIGABRT: name = "SIGABRT"; break;
        case SIGPIPE: name = "SIGPIPE"; break;
        case SIGBUS:  name = "SIGBUS"; break;
        case SIGFPE:  name = "SIGFPE"; break;
    }
    fprintf(stderr, "SIGNAL %s (%d) received\n", name, sig);
    fflush(stderr);
    _exit(128 + sig);
}

/* --- Helper: load a DER file into memory --- */
static UA_Byte *loadFile(const char *path, size_t *outSize) {
    FILE *fp = fopen(path, "rb");
    if(!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    *outSize = (size_t)ftell(fp);
    fseek(fp, 0, SEEK_SET);
    UA_Byte *data = (UA_Byte *)malloc(*outSize);
    if(data) fread(data, 1, *outSize, fp);
    fclose(fp);
    return data;
}

static int failures = 0;
static int passes = 0;

#define PASS(name) do { printf("PASS %s\n", name); fflush(stdout); passes++; } while(0)
#define FAIL(name, msg) do { printf("FAIL %s: %s\n", name, msg); fflush(stdout); failures++; } while(0)
#define FAIL_STATUS(name, status) do { \
    printf("FAIL %s: 0x%08x %s\n", name, status, UA_StatusCode_name(status)); \
    fflush(stdout); failures++; \
} while(0)

/* --- Test: GetEndpoints --- */
static void test_get_endpoints(UA_Client *client, const char *url) {
    size_t endpointCount = 0;
    UA_EndpointDescription *endpoints = NULL;
    UA_StatusCode status = UA_Client_getEndpoints(client, url, &endpointCount, &endpoints);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("get_endpoints", status);
        return;
    }
    if(endpointCount == 0) {
        FAIL("get_endpoints", "no endpoints returned");
        UA_Array_delete(endpoints, endpointCount, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
        return;
    }
    printf("DATA get_endpoints:count=%zu\n", endpointCount);
    fflush(stdout);
    PASS("get_endpoints");
    UA_Array_delete(endpoints, endpointCount, &UA_TYPES[UA_TYPES_ENDPOINTDESCRIPTION]);
}

/* --- Test: Browse Root --- */
static void test_browse_root(UA_Client *client) {
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.requestedMaxReferencesPerNode = 0;
    req.nodesToBrowseSize = 1;
    req.nodesToBrowse = UA_BrowseDescription_new();
    req.nodesToBrowse[0].nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_ROOTFOLDER);
    req.nodesToBrowse[0].resultMask = UA_BROWSERESULTMASK_ALL;
    req.nodesToBrowse[0].browseDirection = UA_BROWSEDIRECTION_FORWARD;
    req.nodesToBrowse[0].referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    req.nodesToBrowse[0].includeSubtypes = UA_TRUE;

    UA_BrowseResponse resp = UA_Client_Service_browse(client, req);
    if(resp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("browse_root", resp.responseHeader.serviceResult);
    } else if(resp.resultsSize < 1 || resp.results[0].statusCode != UA_STATUSCODE_GOOD) {
        FAIL("browse_root", "no results or bad status");
    } else {
        size_t refCount = resp.results[0].referencesSize;
        printf("DATA browse_root:ref_count=%zu\n", refCount);
        fflush(stdout);
        /* Root should have at least Objects, Types, Views */
        int found_objects = 0;
        for(size_t i = 0; i < refCount; i++) {
            UA_ReferenceDescription *ref = &resp.results[0].references[i];
            if(ref->nodeId.nodeId.namespaceIndex == 0 &&
               ref->nodeId.nodeId.identifierType == UA_NODEIDTYPE_NUMERIC &&
               ref->nodeId.nodeId.identifier.numeric == UA_NS0ID_OBJECTSFOLDER) {
                found_objects = 1;
            }
        }
        if(found_objects) {
            PASS("browse_root");
        } else {
            FAIL("browse_root", "Objects folder not found in Root children");
        }
    }
    UA_BrowseRequest_clear(&req);
    UA_BrowseResponse_clear(&resp);
}

/* --- Test: Browse Objects --- */
static void test_browse_objects(UA_Client *client) {
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.requestedMaxReferencesPerNode = 0;
    req.nodesToBrowseSize = 1;
    req.nodesToBrowse = UA_BrowseDescription_new();
    req.nodesToBrowse[0].nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    req.nodesToBrowse[0].resultMask = UA_BROWSERESULTMASK_ALL;
    req.nodesToBrowse[0].browseDirection = UA_BROWSEDIRECTION_FORWARD;
    req.nodesToBrowse[0].referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    req.nodesToBrowse[0].includeSubtypes = UA_TRUE;

    UA_BrowseResponse resp = UA_Client_Service_browse(client, req);
    if(resp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("browse_objects", resp.responseHeader.serviceResult);
    } else if(resp.resultsSize < 1 || resp.results[0].statusCode != UA_STATUSCODE_GOOD) {
        FAIL("browse_objects", "no results or bad status");
    } else {
        size_t refCount = resp.results[0].referencesSize;
        printf("DATA browse_objects:ref_count=%zu\n", refCount);
        fflush(stdout);
        if(refCount > 0) {
            PASS("browse_objects");
        } else {
            FAIL("browse_objects", "no children found under Objects");
        }
    }
    UA_BrowseRequest_clear(&req);
    UA_BrowseResponse_clear(&resp);
}

/* --- Test: Read variable --- */
static void test_read_variable(UA_Client *client, UA_NodeId nodeId, const char *test_name) {
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode status = UA_Client_readValueAttribute(client, nodeId, &value);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS(test_name, status);
    } else if(UA_Variant_isEmpty(&value)) {
        FAIL(test_name, "empty variant returned");
    } else {
        printf("DATA %s:type=%s\n", test_name, value.type->typeName);
        fflush(stdout);
        PASS(test_name);
    }
    UA_Variant_clear(&value);
}

/* --- Test: Write + read-back --- */
static void test_write_readback(UA_Client *client, UA_NodeId nodeId) {
    /* Write a value */
    UA_Int32 writeVal = 12345;
    UA_Variant val;
    UA_Variant_init(&val);
    UA_Variant_setScalar(&val, &writeVal, &UA_TYPES[UA_TYPES_INT32]);
    UA_StatusCode status = UA_Client_writeValueAttribute(client, nodeId, &val);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("write", status);
        return;
    }

    /* Read back */
    UA_Variant readVal;
    UA_Variant_init(&readVal);
    status = UA_Client_readValueAttribute(client, nodeId, &readVal);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("write_readback", status);
        UA_Variant_clear(&readVal);
        return;
    }
    if(!UA_Variant_isScalar(&readVal) || readVal.type != &UA_TYPES[UA_TYPES_INT32]) {
        FAIL("write_readback", "read-back type mismatch");
    } else {
        UA_Int32 result = *(UA_Int32 *)readVal.data;
        if(result == 12345) {
            PASS("write_readback");
        } else {
            char msg[64];
            snprintf(msg, sizeof(msg), "expected 12345, got %d", result);
            FAIL("write_readback", msg);
        }
    }
    UA_Variant_clear(&readVal);
}

/* --- Test: Method call --- */
static void test_method_call(UA_Client *client, UA_NodeId objectId, UA_NodeId methodId) {
    UA_String argVal = UA_STRING("World");
    UA_Variant input;
    UA_Variant_init(&input);
    UA_Variant_setScalar(&input, &argVal, &UA_TYPES[UA_TYPES_STRING]);

    size_t outputSize = 0;
    UA_Variant *output = NULL;
    UA_StatusCode status = UA_Client_call(client, objectId, methodId, 1, &input, &outputSize, &output);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("method_call", status);
        return;
    }
    if(outputSize > 0 && output[0].type == &UA_TYPES[UA_TYPES_STRING]) {
        UA_String *result = (UA_String *)output[0].data;
        printf("DATA method_call:result=%.*s\n", (int)result->length, result->data);
        fflush(stdout);
    }
    PASS("method_call");
    UA_Array_delete(output, outputSize, &UA_TYPES[UA_TYPES_VARIANT]);
}

/* --- Test: TranslateBrowsePathsToNodeIds --- */
static void test_translate_browse_path(UA_Client *client) {
    /* Translate Root -> Objects */
    UA_BrowsePath bp;
    UA_BrowsePath_init(&bp);
    bp.startingNode = UA_NODEID_NUMERIC(0, UA_NS0ID_ROOTFOLDER);
    bp.relativePath.elementsSize = 1;
    bp.relativePath.elements = UA_RelativePathElement_new();
    bp.relativePath.elements[0].referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES);
    bp.relativePath.elements[0].isInverse = UA_FALSE;
    bp.relativePath.elements[0].includeSubtypes = UA_FALSE;
    bp.relativePath.elements[0].targetName = UA_QUALIFIEDNAME_ALLOC(0, "Objects");

    UA_TranslateBrowsePathsToNodeIdsRequest req;
    UA_TranslateBrowsePathsToNodeIdsRequest_init(&req);
    req.browsePathsSize = 1;
    req.browsePaths = &bp;

    UA_TranslateBrowsePathsToNodeIdsResponse resp =
        UA_Client_Service_translateBrowsePathsToNodeIds(client, req);

    if(resp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("translate_browse_path", resp.responseHeader.serviceResult);
    } else if(resp.resultsSize < 1 || resp.results[0].statusCode != UA_STATUSCODE_GOOD) {
        char msg[128];
        if(resp.resultsSize > 0) {
            snprintf(msg, sizeof(msg), "result status: 0x%08x", resp.results[0].statusCode);
        } else {
            snprintf(msg, sizeof(msg), "no results");
        }
        FAIL("translate_browse_path", msg);
    } else if(resp.results[0].targetsSize < 1) {
        FAIL("translate_browse_path", "no targets");
    } else {
        UA_ExpandedNodeId target = resp.results[0].targets[0].targetId;
        if(target.nodeId.namespaceIndex == 0 &&
           target.nodeId.identifierType == UA_NODEIDTYPE_NUMERIC &&
           target.nodeId.identifier.numeric == UA_NS0ID_OBJECTSFOLDER) {
            PASS("translate_browse_path");
        } else {
            FAIL("translate_browse_path", "resolved to wrong node");
        }
    }

    /* Clean up — don't let clear free the stack-allocated bp */
    UA_RelativePathElement_delete(bp.relativePath.elements);
    bp.relativePath.elements = NULL;
    bp.relativePath.elementsSize = 0;
    UA_TranslateBrowsePathsToNodeIdsResponse_clear(&resp);
}

/* --- Test: Subscription with monitored item --- */
static volatile int notification_received = 0;

static void dataChangeCallback(UA_Client *client, UA_UInt32 subId, void *subContext,
                                UA_UInt32 monId, void *monContext, UA_DataValue *value) {
    (void)client; (void)subId; (void)subContext; (void)monId; (void)monContext;
    if(value->hasValue) {
        notification_received = 1;
    }
}

static void test_subscription(UA_Client *client, UA_NodeId monitorNodeId) {
    UA_CreateSubscriptionRequest subReq = UA_CreateSubscriptionRequest_default();
    subReq.requestedPublishingInterval = 100.0;
    UA_CreateSubscriptionResponse subResp = UA_Client_Subscriptions_create(client, subReq, NULL, NULL, NULL);
    if(subResp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("subscription_create", subResp.responseHeader.serviceResult);
        return;
    }
    PASS("subscription_create");

    UA_MonitoredItemCreateRequest monReq = UA_MonitoredItemCreateRequest_default(monitorNodeId);
    monReq.requestedParameters.samplingInterval = 50.0;
    UA_MonitoredItemCreateResult monResp =
        UA_Client_MonitoredItems_createDataChange(client, subResp.subscriptionId,
                                                   UA_TIMESTAMPSTORETURN_BOTH, monReq,
                                                   NULL, dataChangeCallback, NULL);
    if(monResp.statusCode != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("monitored_item_create", monResp.statusCode);
    } else {
        PASS("monitored_item_create");
    }

    /* Run the client event loop a few times to receive notifications */
    notification_received = 0;
    for(int i = 0; i < 20 && !notification_received; i++) {
        UA_Client_run_iterate(client, 100);
    }

    if(notification_received) {
        PASS("subscription_notification");
    } else {
        FAIL("subscription_notification", "no data change notification received");
    }

    /* Delete subscription */
    UA_StatusCode status = UA_Client_Subscriptions_deleteSingle(client, subResp.subscriptionId);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("subscription_delete", status);
    } else {
        PASS("subscription_delete");
    }
}

/* --- Test: RegisterNodes / UnregisterNodes --- */
static void test_register_nodes(UA_Client *client) {
    UA_RegisterNodesRequest req;
    UA_RegisterNodesRequest_init(&req);
    UA_NodeId nodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS);
    req.nodesToRegisterSize = 1;
    req.nodesToRegister = &nodeId;

    UA_RegisterNodesResponse resp = UA_Client_Service_registerNodes(client, req);
    if(resp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("register_nodes", resp.responseHeader.serviceResult);
        UA_RegisterNodesResponse_clear(&resp);
        return;
    }
    if(resp.registeredNodeIdsSize != 1) {
        FAIL("register_nodes", "wrong number of registered nodes");
        UA_RegisterNodesResponse_clear(&resp);
        return;
    }
    PASS("register_nodes");

    /* Unregister */
    UA_UnregisterNodesRequest unreq;
    UA_UnregisterNodesRequest_init(&unreq);
    unreq.nodesToUnregisterSize = 1;
    unreq.nodesToUnregister = resp.registeredNodeIds;

    UA_UnregisterNodesResponse unresp = UA_Client_Service_unregisterNodes(client, unreq);
    if(unresp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("unregister_nodes", unresp.responseHeader.serviceResult);
    } else {
        PASS("unregister_nodes");
    }

    /* Don't clear nodesToUnregister — it points into resp */
    unreq.nodesToUnregister = NULL;
    unreq.nodesToUnregisterSize = 0;
    UA_UnregisterNodesResponse_clear(&unresp);
    UA_RegisterNodesResponse_clear(&resp);
}

/* --- IT17: Error condition tests --- */

static void test_read_nonexistent_node(UA_Client *client) {
    UA_NodeId badNodeId = UA_NODEID_NUMERIC(99, 999999);
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode status = UA_Client_readValueAttribute(client, badNodeId, &value);
    if(status == UA_STATUSCODE_BADNODEIDUNKNOWN) {
        PASS("err_read_nonexistent");
    } else if(status != UA_STATUSCODE_GOOD) {
        /* Any non-Good status is acceptable for a nonexistent node */
        PASS("err_read_nonexistent");
    } else {
        FAIL("err_read_nonexistent", "expected error for nonexistent node, got Good");
    }
    UA_Variant_clear(&value);
}

static void test_write_wrong_type(UA_Client *client, UA_NodeId writeNodeId) {
    /* Try writing a String to an Int32 variable */
    UA_String strVal = UA_STRING("not an integer");
    UA_Variant val;
    UA_Variant_init(&val);
    UA_Variant_setScalar(&val, &strVal, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode status = UA_Client_writeValueAttribute(client, writeNodeId, &val);
    if(status != UA_STATUSCODE_GOOD) {
        /* Expected: BadTypeMismatch or similar */
        printf("DATA err_write_wrong_type:status=0x%08x\n", status);
        fflush(stdout);
        PASS("err_write_wrong_type");
    } else {
        FAIL("err_write_wrong_type", "expected error for type mismatch, got Good");
    }
}

static void test_write_nonexistent_node(UA_Client *client) {
    UA_NodeId badNodeId = UA_NODEID_NUMERIC(99, 999999);
    UA_Int32 writeVal = 42;
    UA_Variant val;
    UA_Variant_init(&val);
    UA_Variant_setScalar(&val, &writeVal, &UA_TYPES[UA_TYPES_INT32]);
    UA_StatusCode status = UA_Client_writeValueAttribute(client, badNodeId, &val);
    if(status != UA_STATUSCODE_GOOD) {
        PASS("err_write_nonexistent");
    } else {
        FAIL("err_write_nonexistent", "expected error for nonexistent node, got Good");
    }
}

static void test_method_wrong_args(UA_Client *client, UA_NodeId objectId, UA_NodeId methodId) {
    /* Call method with no arguments (expects 1 String argument) */
    size_t outputSize = 0;
    UA_Variant *output = NULL;
    UA_StatusCode status = UA_Client_call(client, objectId, methodId, 0, NULL, &outputSize, &output);
    if(status != UA_STATUSCODE_GOOD) {
        printf("DATA err_method_no_args:status=0x%08x\n", status);
        fflush(stdout);
        PASS("err_method_no_args");
    } else {
        FAIL("err_method_no_args", "expected error for missing args, got Good");
        if(output) UA_Array_delete(output, outputSize, &UA_TYPES[UA_TYPES_VARIANT]);
    }
}

static void test_browse_nonexistent_node(UA_Client *client) {
    UA_BrowseRequest req;
    UA_BrowseRequest_init(&req);
    req.requestedMaxReferencesPerNode = 0;
    req.nodesToBrowseSize = 1;
    req.nodesToBrowse = UA_BrowseDescription_new();
    req.nodesToBrowse[0].nodeId = UA_NODEID_NUMERIC(99, 999999);
    req.nodesToBrowse[0].resultMask = UA_BROWSERESULTMASK_ALL;
    req.nodesToBrowse[0].browseDirection = UA_BROWSEDIRECTION_FORWARD;
    req.nodesToBrowse[0].referenceTypeId = UA_NODEID_NUMERIC(0, UA_NS0ID_HIERARCHICALREFERENCES);
    req.nodesToBrowse[0].includeSubtypes = UA_TRUE;

    UA_BrowseResponse resp = UA_Client_Service_browse(client, req);
    if(resp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        /* Service-level error is acceptable */
        PASS("err_browse_nonexistent");
    } else if(resp.resultsSize >= 1 && resp.results[0].statusCode != UA_STATUSCODE_GOOD) {
        /* Per-result error is also acceptable */
        PASS("err_browse_nonexistent");
    } else if(resp.resultsSize >= 1 && resp.results[0].referencesSize == 0) {
        /* No references found is also acceptable for a nonexistent node */
        PASS("err_browse_nonexistent");
    } else {
        FAIL("err_browse_nonexistent", "expected error/empty for nonexistent node");
    }
    UA_BrowseRequest_clear(&req);
    UA_BrowseResponse_clear(&resp);
}

static void test_monitored_item_nonexistent(UA_Client *client) {
    /* Create a subscription, then try to monitor a nonexistent node */
    UA_CreateSubscriptionRequest subReq = UA_CreateSubscriptionRequest_default();
    UA_CreateSubscriptionResponse subResp = UA_Client_Subscriptions_create(client, subReq, NULL, NULL, NULL);
    if(subResp.responseHeader.serviceResult != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("err_monitor_nonexistent", subResp.responseHeader.serviceResult);
        return;
    }

    UA_NodeId badNodeId = UA_NODEID_NUMERIC(99, 999999);
    UA_MonitoredItemCreateRequest monReq = UA_MonitoredItemCreateRequest_default(badNodeId);
    UA_MonitoredItemCreateResult monResp =
        UA_Client_MonitoredItems_createDataChange(client, subResp.subscriptionId,
                                                   UA_TIMESTAMPSTORETURN_BOTH, monReq,
                                                   NULL, dataChangeCallback, NULL);
    if(monResp.statusCode != UA_STATUSCODE_GOOD) {
        PASS("err_monitor_nonexistent");
    } else {
        FAIL("err_monitor_nonexistent", "expected error for nonexistent monitored node");
    }

    UA_Client_Subscriptions_deleteSingle(client, subResp.subscriptionId);
}

int main(int argc, char *argv[]) {
    if(argc < 2) {
        fprintf(stderr, "Usage: %s <opc.tcp://host:port>\n", argv[0]);
        return 1;
    }

    signal(SIGSEGV, signal_handler);
    signal(SIGABRT, signal_handler);
    signal(SIGPIPE, signal_handler);
    signal(SIGBUS, signal_handler);
    signal(SIGFPE, signal_handler);

    const char *url = argv[1];

    /* Optional: node IDs to test against can be passed as extra args */
    /* Default: use standard server nodes */
    UA_NodeId readNodeId = UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERSTATUS_CURRENTTIME);
    UA_NodeId writeNodeId = UA_NODEID_NUMERIC(2, 1001); /* Default test variable */
    UA_NodeId methodObjectId = UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER);
    UA_NodeId methodId = UA_NODEID_NUMERIC(2, 2000); /* Default test method */
    UA_NodeId monitorNodeId = UA_NODEID_NUMERIC(2, 1001); /* Default monitored variable */

    /* Encrypted connection parameters */
    int encrypted = 0;
    const char *cert_path = NULL;
    const char *key_path = NULL;
    const char *trust_path = NULL;
    const char *policy_name = "Basic256Sha256";

    /* Parse optional node ID overrides: --read ns:id --write ns:id --method-object ns:id --method ns:id --monitor ns:id */
    for(int i = 2; i < argc; i++) {
        unsigned int ns, id;
        if(strcmp(argv[i], "--encrypted") == 0) {
            if(i + 3 >= argc) {
                fprintf(stderr, "Error: --encrypted requires 3 arguments: <cert> <key> <trust>\n");
                return 1;
            }
            encrypted = 1;
            cert_path = argv[i+1];
            key_path = argv[i+2];
            trust_path = argv[i+3];
            i += 3;
        } else if(strcmp(argv[i], "--read") == 0 && i + 1 < argc && sscanf(argv[i+1], "%u:%u", &ns, &id) == 2) {
            readNodeId = UA_NODEID_NUMERIC(ns, id);
            i++;
        } else if(strcmp(argv[i], "--write") == 0 && i + 1 < argc && sscanf(argv[i+1], "%u:%u", &ns, &id) == 2) {
            writeNodeId = UA_NODEID_NUMERIC(ns, id);
            i++;
        } else if(strcmp(argv[i], "--method-object") == 0 && i + 1 < argc && sscanf(argv[i+1], "%u:%u", &ns, &id) == 2) {
            methodObjectId = UA_NODEID_NUMERIC(ns, id);
            i++;
        } else if(strcmp(argv[i], "--method") == 0 && i + 1 < argc && sscanf(argv[i+1], "%u:%u", &ns, &id) == 2) {
            methodId = UA_NODEID_NUMERIC(ns, id);
            i++;
        } else if(strcmp(argv[i], "--monitor") == 0 && i + 1 < argc && sscanf(argv[i+1], "%u:%u", &ns, &id) == 2) {
            monitorNodeId = UA_NODEID_NUMERIC(ns, id);
            i++;
        } else if(strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
            policy_name = argv[i+1];
            i++;
        } else if(strcmp(argv[i], "--skip-write") == 0) {
            writeNodeId = UA_NODEID_NULL;
        } else if(strcmp(argv[i], "--skip-method") == 0) {
            methodId = UA_NODEID_NULL;
        }
    }

    UA_Client *client = UA_Client_new();
    UA_ClientConfig *config = UA_Client_getConfig(client);

    if(encrypted) {
        /* Load client certificate */
        size_t cert_len = 0;
        UA_Byte *cert_data = loadFile(cert_path, &cert_len);
        if(!cert_data) {
            fprintf(stderr, "Error: failed to load client certificate: %s\n", cert_path);
            UA_Client_delete(client);
            return 1;
        }
        UA_ByteString certificate = {cert_len, cert_data};

        /* Load client private key */
        size_t key_len = 0;
        UA_Byte *key_data = loadFile(key_path, &key_len);
        if(!key_data) {
            fprintf(stderr, "Error: failed to load client private key: %s\n", key_path);
            free(cert_data);
            UA_Client_delete(client);
            return 1;
        }
        UA_ByteString privateKey = {key_len, key_data};

        /* Load server/trust certificate */
        size_t trust_len = 0;
        UA_Byte *trust_data = loadFile(trust_path, &trust_len);
        if(!trust_data) {
            fprintf(stderr, "Error: failed to load trust certificate: %s\n", trust_path);
            free(cert_data);
            free(key_data);
            UA_Client_delete(client);
            return 1;
        }
        UA_ByteString trustList = {trust_len, trust_data};

        /* Configure client with encryption (registers Basic128Rsa15, Basic256, Basic256Sha256) */
        UA_StatusCode retval = UA_ClientConfig_setDefaultEncryption(
            config, certificate, privateKey, &trustList, 1, NULL, 0);
        if(retval != UA_STATUSCODE_GOOD) {
            fprintf(stderr, "Error: failed to configure encryption: 0x%08x %s\n",
                    retval, UA_StatusCode_name(retval));
            free(cert_data);
            free(key_data);
            free(trust_data);
            UA_Client_delete(client);
            return 1;
        }

        /* Register additional security policies (Aes128, Aes256_RsaPss) */
        size_t nPolicies = config->securityPoliciesSize;
        UA_SecurityPolicy *sp = (UA_SecurityPolicy *)
            UA_realloc(config->securityPolicies, sizeof(UA_SecurityPolicy) * (nPolicies + 2));
        if(sp) {
            config->securityPolicies = sp;
            retval = UA_SecurityPolicy_Aes128Sha256RsaOaep(
                &sp[nPolicies], certificate, privateKey, config->logging);
            if(retval == UA_STATUSCODE_GOOD)
                config->securityPoliciesSize++;

            retval = UA_SecurityPolicy_Aes256Sha256RsaPss(
                &sp[config->securityPoliciesSize], certificate, privateKey, config->logging);
            if(retval == UA_STATUSCODE_GOOD)
                config->securityPoliciesSize++;
        }

        /* Set security policy based on --policy argument */
        char policy_uri[256];
        snprintf(policy_uri, sizeof(policy_uri),
                 "http://opcfoundation.org/UA/SecurityPolicy#%s", policy_name);
        config->securityPolicyUri = UA_STRING_ALLOC(policy_uri);

        free(cert_data);
        free(key_data);
        free(trust_data);

        printf("ENCRYPTED %s\n", policy_name);
        fflush(stdout);
    } else {
        UA_ClientConfig_setDefault(config);
    }

    printf("CONNECTING %s\n", url);
    fflush(stdout);

    UA_StatusCode status = UA_Client_connect(client, url);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("connect", status);
        printf("SUMMARY passed=%d failed=%d\n", passes, failures);
        UA_Client_delete(client);
        return 1;
    }
    PASS("connect");

    /* Run all tests */
    test_get_endpoints(client, url);
    test_browse_root(client);
    test_browse_objects(client);
    test_read_variable(client, readNodeId, "read_variable");
    if(!UA_NodeId_isNull(&writeNodeId)) {
        test_write_readback(client, writeNodeId);
    }
    if(!UA_NodeId_isNull(&methodId)) {
        test_method_call(client, methodObjectId, methodId);
    }
    test_translate_browse_path(client);
    test_subscription(client, monitorNodeId);
    test_register_nodes(client);

    /* IT17: Error condition tests */
    test_read_nonexistent_node(client);
    if(!UA_NodeId_isNull(&writeNodeId)) {
        test_write_wrong_type(client, writeNodeId);
        test_write_nonexistent_node(client);
    }
    if(!UA_NodeId_isNull(&methodId)) {
        test_method_wrong_args(client, methodObjectId, methodId);
    }
    test_browse_nonexistent_node(client);
    test_monitored_item_nonexistent(client);

    /* Disconnect */
    status = UA_Client_disconnect(client);
    if(status != UA_STATUSCODE_GOOD) {
        FAIL_STATUS("disconnect", status);
    } else {
        PASS("disconnect");
    }

    UA_Client_delete(client);

    printf("SUMMARY passed=%d failed=%d\n", passes, failures);
    fflush(stdout);
    return failures > 0 ? 1 : 0;
}
