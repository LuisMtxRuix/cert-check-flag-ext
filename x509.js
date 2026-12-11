function readDerElement(bytes, offset) {
  if (offset >= bytes.length) throw new Error("Estructura DER incompleta.");

  const tag = bytes[offset++];
  if (offset >= bytes.length) throw new Error("Longitud DER incompleta.");

  let length = bytes[offset++];
  if (length & 0x80) {
    const lengthBytes = length & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4 || offset + lengthBytes > bytes.length) {
      throw new Error("Longitud DER no válida.");
    }

    length = 0;
    for (let index = 0; index < lengthBytes; index += 1) {
      length = length * 256 + bytes[offset++];
    }
  }

  const end = offset + length;
  if (end > bytes.length) throw new Error("El certificado DER está truncado.");

  return { tag, valueStart: offset, end };
}

function readDerChildren(bytes, element) {
  const children = [];
  let offset = element.valueStart;

  while (offset < element.end) {
    const child = readDerElement(bytes, offset);
    children.push(child);
    offset = child.end;
  }

  if (offset !== element.end) throw new Error("Estructura DER no válida.");
  return children;
}

function decodeObjectIdentifier(bytes, element) {
  const subidentifiers = [];
  let value = 0;

  for (let index = element.valueStart; index < element.end; index += 1) {
    const byte = bytes[index];
    value = value * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      subidentifiers.push(value);
      value = 0;
    }
  }

  if (value !== 0 || subidentifiers.length === 0) {
    throw new Error("Identificador ASN.1 no válido.");
  }

  const first = subidentifiers.shift();
  const firstArc = Math.min(Math.floor(first / 40), 2);
  return [firstArc, first - firstArc * 40, ...subidentifiers].join(".");
}

function decodeAsn1String(bytes, element) {
  const value = bytes.subarray(element.valueStart, element.end);

  if (element.tag === 0x0c) return new TextDecoder("utf-8").decode(value);
  if (element.tag === 0x1e) {
    let result = "";
    for (let index = 0; index + 1 < value.length; index += 2) {
      result += String.fromCharCode((value[index] << 8) | value[index + 1]);
    }
    return result;
  }

  return Array.from(value, (byte) => String.fromCharCode(byte)).join("");
}

function parseIssuer(bytes, nameElement) {
  const fields = {};
  const names = readDerChildren(bytes, nameElement);

  for (const relativeName of names) {
    for (const attribute of readDerChildren(bytes, relativeName)) {
      const parts = readDerChildren(bytes, attribute);
      if (parts.length < 2 || parts[0].tag !== 0x06) continue;

      const oid = decodeObjectIdentifier(bytes, parts[0]);
      const fieldName = oid === "2.5.4.3" ? "CN" : oid === "2.5.4.10" ? "O" : null;
      if (fieldName && !fields[fieldName]) {
        fields[fieldName] = decodeAsn1String(bytes, parts[1]);
      }
    }
  }

  return fields.CN || fields.O || "Desconocido";
}

function parseCertificateTime(bytes, element) {
  const value = new TextDecoder("ascii").decode(
    bytes.subarray(element.valueStart, element.end)
  );
  let match;
  let year;
  let month;
  let day;
  let hour;
  let minute;
  let second;
  let fraction = "";
  let timezone;

  if (element.tag === 0x17) {
    match = value.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/);
    if (!match) throw new Error("Fecha UTCTime del certificado no válida.");

    year = Number(match[1]);
    year += year >= 50 ? 1900 : 2000;
    month = Number(match[2]);
    day = Number(match[3]);
    hour = Number(match[4]);
    minute = Number(match[5]);
    second = Number(match[6] || 0);
    timezone = match[7];
  } else if (element.tag === 0x18) {
    match = value.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,](\d+))?(Z|[+-]\d{4})$/);
    if (!match) throw new Error("Fecha GeneralizedTime del certificado no válida.");

    year = Number(match[1]);
    month = Number(match[2]);
    day = Number(match[3]);
    hour = Number(match[4]);
    minute = Number(match[5]);
    second = Number(match[6] || 0);
    fraction = match[7] || "";
    timezone = match[8];
  } else {
    throw new Error("Tipo de fecha ASN.1 no compatible.");
  }

  const milliseconds = Number((fraction + "000").slice(0, 3));
  let timestamp = Date.UTC(year, month - 1, day, hour, minute, second, milliseconds);

  if (timezone !== "Z") {
    const offsetMinutes = Number(timezone.slice(1, 3)) * 60 + Number(timezone.slice(3, 5));
    timestamp -= (timezone[0] === "+" ? 1 : -1) * offsetMinutes * 60 * 1000;
  }

  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) throw new Error("Fecha del certificado no válida.");
  return date.toISOString();
}

function isValiditySequence(bytes, element) {
  if (element.tag !== 0x30) return false;

  try {
    const fields = readDerChildren(bytes, element);
    return (
      fields.length === 2 &&
      fields.every((field) => field.tag === 0x17 || field.tag === 0x18)
    );
  } catch {
    return false;
  }
}

function parseX509Certificate(rawDer) {
  const bytes = rawDer instanceof ArrayBuffer
    ? new Uint8Array(rawDer)
    : new Uint8Array(rawDer.buffer, rawDer.byteOffset, rawDer.byteLength);
  const certificate = readDerElement(bytes, 0);
  if (certificate.tag !== 0x30) throw new Error("El certificado no es una secuencia X.509.");

  const certificateFields = readDerChildren(bytes, certificate);
  const tbsCertificate = certificateFields[0];
  if (!tbsCertificate || tbsCertificate.tag !== 0x30) {
    throw new Error("No se encontró la información X.509 del certificado.");
  }

  const fields = readDerChildren(bytes, tbsCertificate);
  const validityIndex = fields.findIndex((field) => isValiditySequence(bytes, field));
  if (validityIndex < 1) {
    const tags = fields.map((field) => `0x${field.tag.toString(16)}`).join(", ");
    throw new Error(`No se encontró el periodo de validez X.509. Campos detectados: ${tags}.`);
  }

  const issuer = fields[validityIndex - 1];
  const validityFields = readDerChildren(bytes, fields[validityIndex]);
  if (issuer.tag !== 0x30) throw new Error("No se encontró el emisor X.509.");

  return {
    issuer: parseIssuer(bytes, issuer),
    validFrom: parseCertificateTime(bytes, validityFields[0]),
    expiresAt: parseCertificateTime(bytes, validityFields[1])
  };
}
