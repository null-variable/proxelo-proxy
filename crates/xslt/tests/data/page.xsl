<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html" encoding="utf-8"/>
  <xsl:param name="who" select="'nobody'"/>
  <xsl:param name="q"/>
  <xsl:param name="s"/>
  <xsl:template match="/doc">
    <html><body><h1><xsl:value-of select="title"/></h1>
    <p>who=<xsl:value-of select="$who"/> q=<xsl:value-of select="$q"/> s=<xsl:value-of select="$s"/> lang=<xsl:value-of select="@lang"/></p>
    <ul><xsl:for-each select="item"><li><xsl:value-of select="@n"/>:<xsl:value-of select="."/></li></xsl:for-each></ul>
    </body></html>
  </xsl:template>
</xsl:stylesheet>
