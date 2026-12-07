/*
 * The libxml2, libxslt and libexslt work of nginx's
 * ngx_http_xslt_filter_module, compiled against the installed headers so
 * the structures it touches (xmlParserCtxt, xmlSAXHandler, xsltStylesheet)
 * have their real layout. Each step follows the module call for call.
 */

#include <stdlib.h>
#include <string.h>

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/SAX2.h>
#include <libxslt/xslt.h>
#include <libxslt/xsltInternals.h>
#include <libxslt/transform.h>
#include <libxslt/variables.h>
#include <libxslt/xsltutils.h>
#include <libexslt/exslt.h>

/* ngx_http_xslt_filter_init: once per process. */
void
pxl_init(void)
{
    xmlInitParser();
    exsltRegisterAll();
}

/* xml_entities */
xmlDtdPtr
pxl_dtd_load(const char *path)
{
    return xmlParseDTD(NULL, (const xmlChar *) path);
}

void
pxl_dtd_free(xmlDtdPtr dtd)
{
    xmlFreeDtd(dtd);
}

/* xslt_stylesheet */
xsltStylesheetPtr
pxl_sheet_load(const char *path)
{
    return xsltParseStylesheetFile((const xmlChar *) path);
}

void
pxl_sheet_free(xsltStylesheetPtr s)
{
    xsltFreeStylesheet(s);
}

/* What one parse needs from the location's configuration. */
typedef struct {
    xmlDtdPtr dtd;
    int external_entities;
} pxl_parse;

/*
 * ngx_http_xslt_sax_external_subset with NGX_HTTP_XSLT_REUSE_DTD: the
 * document's external subset is the configured DTD, whatever it names.
 */
static void
pxl_external_subset(void *data, const xmlChar *name,
    const xmlChar *externalId, const xmlChar *systemId)
{
    xmlParserCtxtPtr ctxt = data;
    pxl_parse *p = ctxt->sax->_private;

    (void) name;
    (void) externalId;
    (void) systemId;
    ctxt->myDoc->extSubset = p->dtd;
}

/*
 * ngx_http_xslt_sax_entity_decl: without xml_external_entities, entities
 * with a system identifier lose it, so they cannot read files.
 */
static void
pxl_entity_decl(void *data, const xmlChar *name, int type,
    const xmlChar *publicId, const xmlChar *systemId, xmlChar *content)
{
    xmlParserCtxtPtr ctxt = data;
    pxl_parse *p = ctxt->sax->_private;

    if (systemId && !p->external_entities) {
        if (publicId) {
            xmlSAX2EntityDecl(data, name, type, publicId, (xmlChar *) "",
                              content);
        } else if (type == XML_EXTERNAL_GENERAL_PARSED_ENTITY) {
            xmlSAX2EntityDecl(data, name, XML_INTERNAL_GENERAL_ENTITY,
                              NULL, NULL, (xmlChar *) "");
        } else if (type == XML_EXTERNAL_PARAMETER_ENTITY) {
            xmlSAX2EntityDecl(data, name, XML_INTERNAL_PARAMETER_ENTITY,
                              NULL, NULL, (xmlChar *) "");
        }
        return;
    }
    xmlSAX2EntityDecl(data, name, type, publicId, systemId, content);
}

/* nginx logs parse errors; nothing is printed here. */
static void
pxl_sax_error(void *data, const char *msg, ...)
{
    (void) data;
    (void) msg;
}

/*
 * ngx_http_xslt_add_chunk and the end of ngx_http_xslt_body_filter for a
 * whole body: the document when it is well-formed, else NULL.
 */
xmlDocPtr
pxl_parse_doc(const char *data, int len, xmlDtdPtr dtd, int external_entities)
{
    pxl_parse p = { dtd, external_entities };
    xmlParserCtxtPtr ctxt;
    xmlDocPtr doc;
    int err, well_formed;

    ctxt = xmlCreatePushParserCtxt(NULL, NULL, NULL, 0, NULL);
    if (ctxt == NULL) {
        return NULL;
    }
    xmlCtxtUseOptions(ctxt, XML_PARSE_NOENT|XML_PARSE_DTDLOAD
                            |XML_PARSE_NONET|XML_PARSE_NOWARNING);
    ctxt->sax->externalSubset = pxl_external_subset;
    ctxt->sax->entityDecl = pxl_entity_decl;
    ctxt->sax->setDocumentLocator = NULL;
    ctxt->sax->error = pxl_sax_error;
    ctxt->sax->fatalError = pxl_sax_error;
    ctxt->sax->_private = &p;

    err = xmlParseChunk(ctxt, data, len, 1);
    doc = ctxt->myDoc;
    well_formed = ctxt->wellFormed;
    xmlFreeParserCtxt(ctxt);
    if (doc == NULL) {
        return NULL;
    }
    /* The configured DTD is shared: the document must not free it. */
    doc->extSubset = NULL;
    if (err != 0 || !well_formed) {
        xmlFreeDoc(doc);
        return NULL;
    }
    return doc;
}

/*
 * One xsltApplyStylesheetUser step of ngx_http_xslt_apply_stylesheet.
 * `params` is the name/value list for xsltApplyStylesheetUser, NULL
 * terminated; `quoted` the xslt_string_param pairs, quoted with
 * xsltQuoteOneUserParam first, `nquoted` of them. The input document is
 * freed; the result is returned, NULL on failure.
 */
xmlDocPtr
pxl_apply(xsltStylesheetPtr sheet, xmlDocPtr doc, const char **params,
    const char **quoted, int nquoted)
{
    xsltTransformContextPtr transform;
    xmlDocPtr res;
    int i;

    transform = xsltNewTransformContext(sheet, doc);
    if (transform == NULL) {
        xmlFreeDoc(doc);
        return NULL;
    }
    for (i = 0; i < nquoted; i++) {
        if (xsltQuoteOneUserParam(transform, (const xmlChar *) quoted[2 * i],
                                  (const xmlChar *) quoted[2 * i + 1])
            != 0)
        {
            xsltFreeTransformContext(transform);
            xmlFreeDoc(doc);
            return NULL;
        }
    }
    res = xsltApplyStylesheetUser(sheet, doc, params, NULL, NULL, transform);
    xsltFreeTransformContext(transform);
    xmlFreeDoc(doc);
    return res;
}

/* ngx_http_xslt_content_type and ngx_http_xslt_encoding. */
static const xmlChar *
pxl_media_type(xsltStylesheetPtr s)
{
    const xmlChar *t;

    if (s->mediaType) {
        return s->mediaType;
    }
    for (s = s->imports; s; s = s->next) {
        t = pxl_media_type(s);
        if (t) {
            return t;
        }
    }
    return NULL;
}

static const xmlChar *
pxl_encoding(xsltStylesheetPtr s)
{
    const xmlChar *e;

    if (s->encoding) {
        return s->encoding;
    }
    for (s = s->imports; s; s = s->next) {
        e = pxl_encoding(s);
        if (e) {
            return e;
        }
    }
    return NULL;
}

const char *
pxl_sheet_media_type(xsltStylesheetPtr s)
{
    return (const char *) pxl_media_type(s);
}

const char *
pxl_sheet_encoding(xsltStylesheetPtr s)
{
    return (const char *) pxl_encoding(s);
}

/*
 * The end of ngx_http_xslt_apply_stylesheet: the result serialized as the
 * last stylesheet's xsl:output says, into *out (freed with pxl_free), and
 * whether it is an HTML document. The document is freed. Returns the
 * length, -1 on failure.
 */
int
pxl_save(xmlDocPtr doc, xsltStylesheetPtr sheet, char **out, int *html)
{
    xmlChar *buf = NULL;
    int len = 0, rc;

    *html = doc->type == XML_HTML_DOCUMENT_NODE;
    rc = xsltSaveResultToString(&buf, &len, doc, sheet);
    xmlFreeDoc(doc);
    if (rc != 0) {
        return -1;
    }
    *out = (char *) buf;
    return len;
}

void
pxl_free(void *p)
{
    xmlFree(p);
}

void
pxl_doc_free(xmlDocPtr doc)
{
    xmlFreeDoc(doc);
}
