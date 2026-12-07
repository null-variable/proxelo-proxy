<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="xml" media-type="application/x-wrapped" encoding="ISO-8859-1" indent="yes"/>
  <xsl:param name="tag"/>
  <xsl:template match="/"><wrapped tag="{$tag}"><xsl:copy-of select="."/></wrapped></xsl:template>
</xsl:stylesheet>
