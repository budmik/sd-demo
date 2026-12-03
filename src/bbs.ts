import * as bbs from '@digitalbazaar/bbs-signatures';

async function demo(): Promise<void> {
  const encoder = new TextEncoder();

  // генерация пары ключей (БГУ)
  const { secretKey, publicKey } = await bbs.generateKeyPair({ ciphersuite: "BLS12-381-SHA-256" });

  // поля студенческого билета
  const rawAttributes: string[] = [
    'last_name:Будник',
    'first_name:Михаил',
    'birth_date:2007-07-10',
    'is_adult:true',            // раскрываем
    'faculty:ФПМИ',             // раскрываем
    'course:3',
    'id_number:2423311',
    'education_form:дневная',
    'funding_type:платная',
    'average_score:8.3',
  ];

  const messages: Uint8Array[] = rawAttributes.map((attr) => encoder.encode(attr));
  const header: Uint8Array = encoder.encode(
    'iss=did:web:bsu.by;vct=StudentIdCard;exp=2029-08-01',
  );

  // эмиссия
  const signature: Uint8Array = await bbs.sign({
    secretKey,
    publicKey,
    header,
    messages,
    ciphersuite: "BLS12-381-SHA-256"
  });

  // проверка подлинности полученного билета перед сохранением
  const fullSigValid = await bbs.verifySignature({
    publicKey,
    signature,
    header,
    messages,
    ciphersuite: "BLS12-381-SHA-256",
  });

  const disclosedMessageIndexes = [3, 4];
  const disclosedMessages = disclosedMessageIndexes.map((idx) => messages[idx]);

  // предъявление в библиотеку БГУ
  const libraryPresentationHeader = encoder.encode(
    'aud=https://library.bsu.by;nonce=9f8e7d6c5b4a3210',
  );
  const proofLibrary: Uint8Array = await bbs.deriveProof({
    publicKey,
    signature,
    header,
    messages,
    presentationHeader: libraryPresentationHeader,
    disclosedMessageIndexes,
    ciphersuite: "BLS12-381-SHA-256",
  });

  // предъявление в музей
  const museumPresentationHeader = encoder.encode(
    'aud=https://artmuseum.by;nonce=1a2b3c4d5e6f7080',
  );
  const proofMuseum: Uint8Array = await bbs.deriveProof({
    publicKey,
    signature,
    header,
    messages,
    presentationHeader: museumPresentationHeader,
    disclosedMessageIndexes,
    ciphersuite: "BLS12-381-SHA-256",
  });

  // проверка обоих доказательств без доступа к исходной подписи и скрытым полям
  const libraryVerified = await bbs.verifyProof({
    publicKey,
    proof: proofLibrary,
    header,
    presentationHeader: libraryPresentationHeader,
    disclosedMessages,
    disclosedMessageIndexes,
    ciphersuite: "BLS12-381-SHA-256",
  });

  const museumVerified = await bbs.verifyProof({
    publicKey,
    proof: proofMuseum,
    header,
    presentationHeader: museumPresentationHeader,
    disclosedMessages,
    disclosedMessageIndexes,
    ciphersuite: "BLS12-381-SHA-256",
  });

  console.log('--- результаты BBS (BLS12-381-SHA-256) ---');
  console.log(`размер открытого ключа БГУ: ${publicKey.length} байт`);
  console.log(`размер полной подписи: ${signature.length} байт (корректна: ${fullSigValid})`);
  console.log(`размер доказательства: ${proofLibrary.length} байт`);
  console.log(`верификация библиотекой: ${libraryVerified}`);
  console.log(`верификация музеем: ${museumVerified}`);
  console.log(`совпадают ли доказательства: ${Buffer.compare(proofLibrary, proofMuseum) === 0}`);
}

demo().catch((err) => {
  console.error('ошибка при выполнении демонстрации:', err);
  process.exitCode = 1;
});