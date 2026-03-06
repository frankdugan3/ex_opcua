/*
 * pubsub_interop.c — PubSub UADP interop test helper for open62541 v1.5
 *
 * Usage:
 *   pubsub_interop --publish --port <port> [--duration <ms>]
 *   pubsub_interop --subscribe --port <port> [--timeout <ms>]
 *
 * Publisher mode:
 *   Publishes two fields (Int32=42, Double=3.14159) via UADP over UDP multicast.
 *   Outputs "PUBLISHING" to stdout when ready.
 *
 * Subscriber mode:
 *   Listens for UADP messages matching publisher_id=2234, writer_group_id=100,
 *   dataset_writer_id=62541. Outputs "RECEIVED" lines when data arrives.
 */

#include <open62541/server.h>
#include <open62541/server_config_default.h>
#include <open62541/server_pubsub.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#define PUB_ID       2234
#define WG_ID        100
#define DSW_ID       62541
#define MC_ADDR      "224.0.0.22"
#define TRANSPORT_PROFILE "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp"

static volatile UA_Boolean running = true;
static void stopHandler(int sign) { (void)sign; running = false; }

static void fill_metadata(UA_DataSetMetaDataType *md) {
    UA_DataSetMetaDataType_init(md);
    md->name = UA_STRING("TestDataSet");
    md->fieldsSize = 2;
    md->fields = (UA_FieldMetaData *)
        UA_Array_new(md->fieldsSize, &UA_TYPES[UA_TYPES_FIELDMETADATA]);

    UA_FieldMetaData_init(&md->fields[0]);
    UA_NodeId_copy(&UA_TYPES[UA_TYPES_INT32].typeId, &md->fields[0].dataType);
    md->fields[0].builtInType = UA_NS0ID_INT32;
    md->fields[0].name = UA_STRING("TestInt32");
    md->fields[0].valueRank = -1;

    UA_FieldMetaData_init(&md->fields[1]);
    UA_NodeId_copy(&UA_TYPES[UA_TYPES_DOUBLE].typeId, &md->fields[1].dataType);
    md->fields[1].builtInType = UA_NS0ID_DOUBLE;
    md->fields[1].name = UA_STRING("TestDouble");
    md->fields[1].valueRank = -1;
}

/* ---- Publisher ---- */
static int run_publisher(int port, int duration_ms) {
    UA_Server *server = UA_Server_new();
    UA_ServerConfig_setMinimal(UA_Server_getConfig(server), 0, NULL);

    /* Variables with known values */
    UA_VariableAttributes iAttr = UA_VariableAttributes_default;
    UA_Int32 intVal = 42;
    UA_Variant_setScalar(&iAttr.value, &intVal, &UA_TYPES[UA_TYPES_INT32]);
    iAttr.displayName = UA_LOCALIZEDTEXT("en-US", "TestInt32");
    iAttr.dataType = UA_TYPES[UA_TYPES_INT32].typeId;
    iAttr.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_NodeId intNodeId = UA_NODEID_NUMERIC(1, 1000);
    UA_Server_addVariableNode(server, intNodeId,
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
        UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES),
        UA_QUALIFIEDNAME(1, "TestInt32"),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE),
        iAttr, NULL, NULL);

    UA_VariableAttributes dAttr = UA_VariableAttributes_default;
    UA_Double dblVal = 3.14159;
    UA_Variant_setScalar(&dAttr.value, &dblVal, &UA_TYPES[UA_TYPES_DOUBLE]);
    dAttr.displayName = UA_LOCALIZEDTEXT("en-US", "TestDouble");
    dAttr.dataType = UA_TYPES[UA_TYPES_DOUBLE].typeId;
    dAttr.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_NodeId dblNodeId = UA_NODEID_NUMERIC(1, 1001);
    UA_Server_addVariableNode(server, dblNodeId,
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
        UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES),
        UA_QUALIFIEDNAME(1, "TestDouble"),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE),
        dAttr, NULL, NULL);

    /* PubSub Connection */
    char urlBuf[128];
    snprintf(urlBuf, sizeof(urlBuf), "opc.udp://%s:%d/", MC_ADDR, port);
    UA_PubSubConnectionConfig connConfig;
    memset(&connConfig, 0, sizeof(connConfig));
    connConfig.name = UA_STRING("TestConn");
    connConfig.transportProfileUri = UA_STRING(TRANSPORT_PROFILE);
    UA_NetworkAddressUrlDataType addr = {UA_STRING_NULL, UA_STRING(urlBuf)};
    UA_Variant_setScalar(&connConfig.address, &addr,
        &UA_TYPES[UA_TYPES_NETWORKADDRESSURLDATATYPE]);
    connConfig.publisherId.idType = UA_PUBLISHERIDTYPE_UINT16;
    connConfig.publisherId.id.uint16 = PUB_ID;
    UA_NodeId connId;
    UA_StatusCode rv = UA_Server_addPubSubConnection(server, &connConfig, &connId);
    if(rv != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "addPubSubConnection: 0x%08x\n", rv);
        UA_Server_delete(server); return 1;
    }

    /* Published DataSet */
    UA_PublishedDataSetConfig pdsConfig;
    memset(&pdsConfig, 0, sizeof(pdsConfig));
    pdsConfig.publishedDataSetType = UA_PUBSUB_DATASET_PUBLISHEDITEMS;
    pdsConfig.name = UA_STRING("TestPDS");
    UA_NodeId pdsId;
    UA_Server_addPublishedDataSet(server, &pdsConfig, &pdsId);

    /* Fields */
    UA_DataSetFieldConfig fCfg;
    memset(&fCfg, 0, sizeof(fCfg));
    fCfg.dataSetFieldType = UA_PUBSUB_DATASETFIELD_VARIABLE;
    fCfg.field.variable.fieldNameAlias = UA_STRING("TestInt32");
    fCfg.field.variable.publishParameters.publishedVariable = intNodeId;
    fCfg.field.variable.publishParameters.attributeId = UA_ATTRIBUTEID_VALUE;
    UA_Server_addDataSetField(server, pdsId, &fCfg, NULL);

    memset(&fCfg, 0, sizeof(fCfg));
    fCfg.dataSetFieldType = UA_PUBSUB_DATASETFIELD_VARIABLE;
    fCfg.field.variable.fieldNameAlias = UA_STRING("TestDouble");
    fCfg.field.variable.publishParameters.publishedVariable = dblNodeId;
    fCfg.field.variable.publishParameters.attributeId = UA_ATTRIBUTEID_VALUE;
    UA_Server_addDataSetField(server, pdsId, &fCfg, NULL);

    /* WriterGroup */
    UA_WriterGroupConfig wgCfg;
    memset(&wgCfg, 0, sizeof(wgCfg));
    wgCfg.name = UA_STRING("TestWG");
    wgCfg.publishingInterval = 100;
    wgCfg.writerGroupId = WG_ID;
    wgCfg.encodingMimeType = UA_PUBSUB_ENCODING_UADP;

    UA_UadpWriterGroupMessageDataType wgMsg;
    UA_UadpWriterGroupMessageDataType_init(&wgMsg);
    wgMsg.networkMessageContentMask =
        (UA_UadpNetworkMessageContentMask)(
            UA_UADPNETWORKMESSAGECONTENTMASK_PUBLISHERID |
            UA_UADPNETWORKMESSAGECONTENTMASK_GROUPHEADER |
            UA_UADPNETWORKMESSAGECONTENTMASK_WRITERGROUPID |
            UA_UADPNETWORKMESSAGECONTENTMASK_PAYLOADHEADER);
    wgCfg.messageSettings.encoding = UA_EXTENSIONOBJECT_DECODED;
    wgCfg.messageSettings.content.decoded.type =
        &UA_TYPES[UA_TYPES_UADPWRITERGROUPMESSAGEDATATYPE];
    wgCfg.messageSettings.content.decoded.data = &wgMsg;

    UA_NodeId wgId;
    UA_Server_addWriterGroup(server, connId, &wgCfg, &wgId);

    /* DataSetWriter */
    UA_DataSetWriterConfig dwCfg;
    memset(&dwCfg, 0, sizeof(dwCfg));
    dwCfg.name = UA_STRING("TestDSW");
    dwCfg.dataSetWriterId = DSW_ID;
    dwCfg.keyFrameCount = 1;
    UA_Server_addDataSetWriter(server, wgId, pdsId, &dwCfg, NULL);

    /* Enable */
    UA_Server_enableAllPubSubComponents(server);
    UA_Server_run_startup(server);

    fprintf(stdout, "PUBLISHING\n");
    fflush(stdout);

    UA_UInt64 start = UA_DateTime_nowMonotonic();
    while(running) {
        UA_Server_run_iterate(server, true);
        if((UA_DateTime_nowMonotonic() - start) / UA_DATETIME_MSEC > (UA_UInt64)duration_ms)
            break;
    }

    UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    return 0;
}

/* ---- Subscriber ---- */
static int run_subscriber(int port, int timeout_ms) {
    UA_Server *server = UA_Server_new();
    UA_ServerConfig_setMinimal(UA_Server_getConfig(server), 0, NULL);

    /* Target variables with sentinel values */
    UA_VariableAttributes iAttr = UA_VariableAttributes_default;
    UA_Int32 initInt = -1;
    UA_Variant_setScalar(&iAttr.value, &initInt, &UA_TYPES[UA_TYPES_INT32]);
    iAttr.displayName = UA_LOCALIZEDTEXT("en-US", "TargetInt32");
    iAttr.dataType = UA_TYPES[UA_TYPES_INT32].typeId;
    iAttr.accessLevel = UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE;
    UA_NodeId intTargetId = UA_NODEID_NUMERIC(1, 50000);
    UA_Server_addVariableNode(server, intTargetId,
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
        UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES),
        UA_QUALIFIEDNAME(1, "TargetInt32"),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE),
        iAttr, NULL, NULL);

    UA_VariableAttributes dAttr = UA_VariableAttributes_default;
    UA_Double initDbl = -1.0;
    UA_Variant_setScalar(&dAttr.value, &initDbl, &UA_TYPES[UA_TYPES_DOUBLE]);
    dAttr.displayName = UA_LOCALIZEDTEXT("en-US", "TargetDouble");
    dAttr.dataType = UA_TYPES[UA_TYPES_DOUBLE].typeId;
    dAttr.accessLevel = UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE;
    UA_NodeId dblTargetId = UA_NODEID_NUMERIC(1, 50001);
    UA_Server_addVariableNode(server, dblTargetId,
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
        UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES),
        UA_QUALIFIEDNAME(1, "TargetDouble"),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE),
        dAttr, NULL, NULL);

    /* PubSub Connection */
    char urlBuf[128];
    snprintf(urlBuf, sizeof(urlBuf), "opc.udp://%s:%d/", MC_ADDR, port);
    UA_PubSubConnectionConfig connConfig;
    memset(&connConfig, 0, sizeof(connConfig));
    connConfig.name = UA_STRING("TestSubConn");
    connConfig.transportProfileUri = UA_STRING(TRANSPORT_PROFILE);
    UA_NetworkAddressUrlDataType addr = {UA_STRING_NULL, UA_STRING(urlBuf)};
    UA_Variant_setScalar(&connConfig.address, &addr,
        &UA_TYPES[UA_TYPES_NETWORKADDRESSURLDATATYPE]);
    connConfig.publisherId.idType = UA_PUBLISHERIDTYPE_UINT32;
    connConfig.publisherId.id.uint32 = 0;
    UA_NodeId connId;
    UA_Server_addPubSubConnection(server, &connConfig, &connId);

    /* ReaderGroup */
    UA_ReaderGroupConfig rgCfg;
    memset(&rgCfg, 0, sizeof(rgCfg));
    rgCfg.name = UA_STRING("TestRG");
    UA_NodeId rgId;
    UA_Server_addReaderGroup(server, connId, &rgCfg, &rgId);

    /* DataSetReader */
    UA_DataSetReaderConfig drCfg;
    memset(&drCfg, 0, sizeof(drCfg));
    drCfg.name = UA_STRING("TestDSR");
    drCfg.publisherId.idType = UA_PUBLISHERIDTYPE_UINT16;
    drCfg.publisherId.id.uint16 = PUB_ID;
    drCfg.writerGroupId = WG_ID;
    drCfg.dataSetWriterId = DSW_ID;

    UA_UadpDataSetReaderMessageDataType readerMsg;
    UA_UadpDataSetReaderMessageDataType_init(&readerMsg);
    readerMsg.networkMessageContentMask =
        (UA_UadpNetworkMessageContentMask)(
            UA_UADPNETWORKMESSAGECONTENTMASK_PUBLISHERID |
            UA_UADPNETWORKMESSAGECONTENTMASK_GROUPHEADER |
            UA_UADPNETWORKMESSAGECONTENTMASK_WRITERGROUPID |
            UA_UADPNETWORKMESSAGECONTENTMASK_PAYLOADHEADER);
    drCfg.messageSettings.encoding = UA_EXTENSIONOBJECT_DECODED;
    drCfg.messageSettings.content.decoded.type =
        &UA_TYPES[UA_TYPES_UADPDATASETREADERMESSAGEDATATYPE];
    drCfg.messageSettings.content.decoded.data = &readerMsg;

    fill_metadata(&drCfg.dataSetMetaData);

    UA_NodeId drId;
    UA_Server_addDataSetReader(server, rgId, &drCfg, &drId);

    /* Target variable mappings */
    UA_FieldTargetDataType targetVars[2];
    memset(targetVars, 0, sizeof(targetVars));
    targetVars[0].attributeId = UA_ATTRIBUTEID_VALUE;
    targetVars[0].targetNodeId = intTargetId;
    targetVars[1].attributeId = UA_ATTRIBUTEID_VALUE;
    targetVars[1].targetNodeId = dblTargetId;
    UA_Server_DataSetReader_createTargetVariables(server, drId, 2, targetVars);

    /* Enable */
    UA_Server_enableAllPubSubComponents(server);
    UA_Server_run_startup(server);

    fprintf(stdout, "LISTENING\n");
    fflush(stdout);

    UA_Boolean intReceived = false, dblReceived = false;
    UA_UInt64 start = UA_DateTime_nowMonotonic();
    while(running && (!intReceived || !dblReceived)) {
        UA_Server_run_iterate(server, true);
        if((UA_DateTime_nowMonotonic() - start) / UA_DATETIME_MSEC > (UA_UInt64)timeout_ms)
            break;

        UA_Variant val;
        UA_Variant_init(&val);
        UA_Server_readValue(server, intTargetId, &val);
        if(!intReceived && val.type == &UA_TYPES[UA_TYPES_INT32]) {
            UA_Int32 v = *(UA_Int32 *)val.data;
            if(v != -1) {
                fprintf(stdout, "RECEIVED Int32=%d\n", (int)v);
                fflush(stdout);
                intReceived = true;
            }
        }
        UA_Variant_clear(&val);

        UA_Variant_init(&val);
        UA_Server_readValue(server, dblTargetId, &val);
        if(!dblReceived && val.type == &UA_TYPES[UA_TYPES_DOUBLE]) {
            UA_Double v = *(UA_Double *)val.data;
            if(v != -1.0) {
                fprintf(stdout, "RECEIVED Double=%.5f\n", v);
                fflush(stdout);
                dblReceived = true;
            }
        }
        UA_Variant_clear(&val);
    }

    if(!intReceived || !dblReceived) {
        fprintf(stdout, "TIMEOUT\n");
        fflush(stdout);
    }

    UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    return (intReceived && dblReceived) ? 0 : 1;
}

int main(int argc, char *argv[]) {
    signal(SIGINT, stopHandler);
    signal(SIGTERM, stopHandler);

    int port = 4840, duration_or_timeout = 10000, mode = 0;
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--publish") == 0) mode = 1;
        else if(strcmp(argv[i], "--subscribe") == 0) mode = 2;
        else if(strcmp(argv[i], "--port") == 0 && i+1 < argc) port = atoi(argv[++i]);
        else if(strcmp(argv[i], "--duration") == 0 && i+1 < argc) duration_or_timeout = atoi(argv[++i]);
        else if(strcmp(argv[i], "--timeout") == 0 && i+1 < argc) duration_or_timeout = atoi(argv[++i]);
    }

    if(mode == 1) return run_publisher(port, duration_or_timeout);
    if(mode == 2) return run_subscriber(port, duration_or_timeout);

    fprintf(stderr, "Usage: %s --publish|--subscribe --port <port> [--duration|--timeout <ms>]\n", argv[0]);
    return 1;
}
