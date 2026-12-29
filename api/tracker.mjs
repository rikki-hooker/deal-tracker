// V0.7.2 dark entry. Neither credentials nor environment flags can activate it.
// The separately reviewed activation diff will connect the hosted dispatcher.
// This entry performs no DB or FUB requests.
import {denied} from '../v072/hosted.js';
export default {fetch(_request){return denied();}};
