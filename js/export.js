(function (global) {
  "use strict";

  /* Экспорт отчётов в PDF и DOCX целиком в браузере: текст не отправляется на сервер. */

  function normalizeText(text) {
    return String(text == null ? "" : text)
      .replace(/\r\n?/g, "\n")
      .replace(/\t/g, "    ")
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, " ");
  }

  function loadScript(src) {
    return new Promise(function (resolve, reject) {
      var s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.onload = function () { resolve(); };
      s.onerror = function () { reject(new Error("Не загрузился " + src)); };
      document.head.appendChild(s);
    });
  }

  var enginePromise = null;
  function ensureEngine() {
    if (!enginePromise) {
      enginePromise = (async function () {
        if (!global.PDFLib) await loadScript("/vendor/pdf-lib.min.js");
        if (!global.fontkit) await loadScript("/vendor/fontkit.umd.min.js");
        if (!global.PDFLib || !global.fontkit) throw new Error("PDF-библиотека недоступна");
      })();
      enginePromise.catch(function () { enginePromise = null; });
    }
    return enginePromise;
  }

  var fontCache = {};
  function loadFont(url) {
    if (!fontCache[url]) {
      fontCache[url] = fetch(url).then(function (r) {
        if (!r.ok) throw new Error("Шрифт: HTTP " + r.status);
        return r.arrayBuffer();
      });
      fontCache[url].catch(function () { delete fontCache[url]; });
    }
    return fontCache[url];
  }

  function wrapLine(line, font, size, maxWidth) {
    if (!line) return [""];
    var cw = font.widthOfTextAtSize("M", size) || size * 0.6;
    var maxChars = Math.max(16, Math.floor(maxWidth / cw));
    var out = [];
    var rest = line;
    while (rest.length > maxChars) {
      var cut = rest.lastIndexOf(" ", maxChars);
      if (cut < maxChars * 0.55) cut = maxChars;
      out.push(rest.slice(0, cut));
      rest = rest.slice(cut);
      if (rest.charAt(0) === " ") rest = rest.slice(1);
    }
    out.push(rest);
    return out;
  }

  async function pdfBlob(text, title) {
    await ensureEngine();
    var PDFLib = global.PDFLib;
    var PDFDocument = PDFLib.PDFDocument;
    var rgb = PDFLib.rgb;

    var doc = await PDFDocument.create();
    if (typeof PDFDocument.registerFontkit === "function") PDFDocument.registerFontkit(global.fontkit);
    else if (typeof doc.registerFontkit === "function") doc.registerFontkit(global.fontkit);
    var cleanTitle = String(title || "DANTATOOL — отчёт").trim() || "DANTATOOL — отчёт";
    doc.setTitle(cleanTitle);
    doc.setAuthor("DANTATOOL Web");
    doc.setCreator("DANTATOOL Web 3.0");
    doc.setSubject("Отчёт сетевой аналитики");
    doc.setProducer("DANTATOOL Web");

    var fontData = await loadFont("/fonts/PTM55FT.ttf");
    var mono = await doc.embedFont(new Uint8Array(fontData));

    var PAGE = [595.28, 841.89];
    var MARGIN = 44;
    var maxW = PAGE[0] - MARGIN * 2;
    var ink = rgb(0.09, 0.07, 0.14);
    var muted = rgb(0.42, 0.38, 0.5);
    var soft = rgb(0.85, 0.83, 0.9);
    var accent = rgb(1, 0.09, 0.31);

    var pages = [];
    var page = doc.addPage(PAGE);
    pages.push(page);
    page.setFont(mono);
    var y = PAGE[1] - MARGIN;

    var titleFontSize = 16;
    var titleLines = wrapLine(cleanTitle, mono, titleFontSize, maxW).slice(0, 2);
    for (var i = 0; i < titleLines.length; i++) {
      page.drawText(titleLines[i], { x: MARGIN, y: y - titleFontSize, size: titleFontSize, color: ink });
      page.drawText(titleLines[i], { x: MARGIN + 0.45, y: y - titleFontSize, size: titleFontSize, color: ink });
      y -= titleFontSize + 4;
    }
    var meta = "DANTATOOL Web 3.0  ·  " + new Date().toLocaleString("ru-RU");
    page.drawText(meta, { x: MARGIN, y: y - 8, size: 7.5, color: muted });
    y -= 16;
    page.drawLine({ start: { x: MARGIN, y: y }, end: { x: PAGE[0] - MARGIN, y: y }, thickness: 1, color: accent, opacity: 0.85 });
    y -= 15;

    var bodySize = 8.5;
    var lineHeight = 11.4;
    var lines = normalizeText(text).split("\n");
    for (var n = 0; n < lines.length; n++) {
      var chunks = wrapLine(lines[n], mono, bodySize, maxW);
      for (var c = 0; c < chunks.length; c++) {
        if (y < MARGIN + 24) {
          page = doc.addPage(PAGE);
          pages.push(page);
          page.setFont(mono);
          y = PAGE[1] - MARGIN - 22;
        }
        if (chunks[c]) {
          page.drawText(chunks[c], { x: MARGIN, y: y, size: bodySize, color: ink });
        }
        y -= lineHeight;
      }
    }

    var total = pages.length;
    pages.forEach(function (p, idx) {
      if (idx > 0) {
        var runHead = "DANTATOOL · " + cleanTitle;
        if (runHead.length > 82) runHead = runHead.slice(0, 81) + "…";
        p.drawText(runHead, { x: MARGIN, y: PAGE[1] - 30, size: 6.5, color: muted });
        p.drawLine({
          start: { x: MARGIN, y: PAGE[1] - 37 },
          end: { x: PAGE[0] - MARGIN, y: PAGE[1] - 37 },
          thickness: 0.4,
          color: soft
        });
      }
      p.drawLine({
        start: { x: MARGIN, y: MARGIN - 10 },
        end: { x: PAGE[0] - MARGIN, y: MARGIN - 10 },
        thickness: 0.5,
        color: soft
      });
      p.drawText("DANTATOOL Web 3.0", { x: MARGIN, y: MARGIN - 22, size: 7, color: muted });
      var num = (idx + 1) + " / " + total;
      var w = mono.widthOfTextAtSize(num, 7);
      p.drawText(num, { x: PAGE[0] - MARGIN - w, y: MARGIN - 22, size: 7, color: muted });
    });

    var bytes = await doc.save();
    return new Blob([bytes], { type: "application/pdf" });
  }

  var CRC_TABLE = null;
  function crc32(bytes) {
    if (!CRC_TABLE) {
      CRC_TABLE = new Uint32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        CRC_TABLE[n] = c >>> 0;
      }
    }
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  function zipStore(entries) {
    var enc = new TextEncoder();
    var parts = [];
    var central = [];
    var offset = 0;
    var now = new Date();
    var dosTime = ((now.getHours() & 31) << 11) | ((now.getMinutes() & 63) << 5) | ((now.getSeconds() & 63) >> 1);
    var dosDate = (((now.getFullYear() - 1980) & 127) << 9) | (((now.getMonth() + 1) & 15) << 5) | (now.getDate() & 31);
    function u16(v) { return new Uint8Array([v & 255, (v >>> 8) & 255]); }
    function u32(v) { return new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]); }

    entries.forEach(function (entry) {
      var name = enc.encode(entry.name);
      var data = entry.data;
      var crc = crc32(data);
      var local = [
        u32(0x04034b50), u16(20), u16(0x0800), u16(0), u16(dosTime), u16(dosDate),
        u32(crc), u32(data.length), u32(data.length), u16(name.length), u16(0), name
      ];
      var localLen = local.reduce(function (sum, p) { return sum + p.length; }, 0);
      local.forEach(function (p) { parts.push(p); });
      parts.push(data);
      central.push([
        u32(0x02014b50), u16(20), u16(20), u16(0x0800), u16(0), u16(dosTime), u16(dosDate),
        u32(crc), u32(data.length), u32(data.length), u16(name.length), u16(0), u16(0), u16(0), u16(0),
        u32(0), u32(offset), name
      ]);
      offset += localLen + data.length;
    });

    var centralStart = offset;
    var centralSize = 0;
    central.forEach(function (cd) {
      cd.forEach(function (p) { parts.push(p); centralSize += p.length; });
    });
    [
      u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length),
      u32(centralSize), u32(centralStart), u16(0)
    ].forEach(function (p) { parts.push(p); });

    var total = parts.reduce(function (sum, p) { return sum + p.length; }, 0);
    var out = new Uint8Array(total);
    var pos = 0;
    parts.forEach(function (p) { out.set(p, pos); pos += p.length; });
    return out;
  }

  function xmlEsc(s) {
    return String(s).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[ch];
    });
  }

  function paragraph(text, opt) {
    opt = opt || {};
    var font = opt.font || "Consolas";
    var size = opt.size || 16;
    var color = opt.color || "1A1626";
    var bold = opt.bold ? "<w:b/><w:bCs/>" : "";
    var after = opt.after || 0;
    return "<w:p><w:pPr><w:spacing w:before=\"0\" w:after=\"" + after + "\" w:line=\"240\" w:lineRule=\"auto\"/></w:pPr>" +
      "<w:r><w:rPr><w:rFonts w:ascii=\"" + font + "\" w:hAnsi=\"" + font + "\" w:cs=\"" + font + "\"/>" +
      bold + "<w:color w:val=\"" + color + "\"/><w:sz w:val=\"" + size + "\"/><w:szCs w:val=\"" + size + "\"/></w:rPr>" +
      "<w:t xml:space=\"preserve\">" + xmlEsc(text) + "</w:t></w:r></w:p>";
  }

  function docxBlob(text, title) {
    var enc = new TextEncoder();
    var cleanTitle = String(title || "DANTATOOL — отчёт").trim() || "DANTATOOL — отчёт";
    var lines = normalizeText(text).split("\n");
    var body = [];
    body.push(paragraph(cleanTitle, { font: "Segoe UI", size: 30, bold: true, color: "111019", after: 120 }));
    body.push(paragraph("DANTATOOL Web 3.0 · " + new Date().toLocaleString("ru-RU"),
      { font: "Consolas", size: 15, color: "6F6589", after: 220 }));
    lines.forEach(function (line) {
      body.push(paragraph(line, { font: "Consolas", size: 16, color: "1A1626" }));
    });

    var documentXml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
      "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>" +
      body.join("") +
      "<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1020\" w:right=\"1020\" w:bottom=\"1020\" w:left=\"1020\"/></w:sectPr>" +
      "</w:body></w:document>";

    var contentTypes = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
      "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
      "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" +
      "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
      "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>" +
      "</Types>";

    var rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
      "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
      "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>" +
      "</Relationships>";

    var files = [
      { name: "[Content_Types].xml", data: enc.encode(contentTypes) },
      { name: "_rels/.rels", data: enc.encode(rels) },
      { name: "word/document.xml", data: enc.encode(documentXml) }
    ];
    return new Blob([zipStore(files)], { type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document" });
  }

  async function loadPdfLib() {
    await ensureEngine();
    return global.PDFLib;
  }

  global.DantaExport = {
    pdf: pdfBlob,
    docx: docxBlob,
    loadPdfLib: loadPdfLib
  };
})(window);
