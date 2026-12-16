import {createHash, timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';

const page = readFileSync(new URL('../lib/page.html', import.meta.url), 'utf8');
const digest = value => createHash('sha256').update(value).digest();

export default {
  fetch(request) {
    const headers = {'Cache-Control':'private, no-store'};
    const password = process.env.JARVIS_PASSWORD;
    if (!password) return new Response('Vercel sozlamalariga JARVIS_PASSWORD qo‘shing.', {status:503, headers});
    const expected = 'Basic ' + Buffer.from('jarvis:' + password, 'utf8').toString('base64');
    if (!timingSafeEqual(digest(request.headers.get('authorization') || ''), digest(expected))) {
      return new Response('JARVIS saytiga kirish', {
        status:401, headers:{...headers, 'WWW-Authenticate':'Basic realm="JARVIS", charset="UTF-8"'}
      });
    }
    if (request.method !== 'GET') return new Response(null, {status:405, headers:{...headers, Allow:'GET'}});
    const url = new URL(request.url);
    if (url.pathname === '/api/profile' || url.searchParams.get('route') === 'profile') {
      return Response.json({name:process.env.JARVIS_NAME || ''}, {headers});
    }
    return new Response(page, {headers:{...headers, 'Content-Type':'text/html; charset=utf-8'}});
  }
};
