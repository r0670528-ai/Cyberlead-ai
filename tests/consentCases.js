// Synthetic leads only. The same fixture goes through both bots and the web UI.
export const headers = [
  'Email','First Name','Last Name','Company','Email Status','LinkedIn URL','Website',
  'Opted Out of Email','Unsubscribe Reason','Email Subscription Status','Email Domain Catch-All',
  'Domain Status','ZeroBounce Status','Last Verified','Contact ID','Unsubscribed from all email','Email 2',
];

export function lead(n, changes = {}) {
  const values = {
    Email:'lea'+n+'@co'+n+'.example', 'First Name':'Lea', 'Last Name':'White', Company:'Group '+n,
    'Email Status':'valid', 'Domain Status':'valid', 'Email Subscription Status':'subscribed', 'ZeroBounce Status':'valid', 'LinkedIn URL':'https://linkedin.com/in/lea-'+n, Website:'www.co'+n+'.example',
    'Contact ID':'id-'+n, 'Unsubscribed from all email':'FALSE', ...changes,
  };
  return headers.map(name => values[name] ?? '');
}

const out = {'Unsubscribed from all email':'TRUE'};
export const cases = [
  {name:'Opted Out of Email', rows:[lead(1,{'Opted Out of Email':'TRUE'})]},
  {name:'Unsubscribe Reason', rows:[lead(2,{'Unsubscribe Reason':'Unsubscribed'})]},
  {name:'Email Subscription Status', rows:[lead(3,{'Email Subscription Status':'unsubscribed'})]},
  {name:'Email Domain Catch-All', rows:[lead(4,{'Email Domain Catch-All':'TRUE'})], catchAll:true},
  {name:'Domain Status', rows:[lead(5,{'Domain Status':'catch_all'})], catchAll:true},
  {name:'ZeroBounce composite', rows:[lead(6,{'ZeroBounce Status':'valid - catch_all'})], catchAll:true},
  {name:'Last Verified', rows:[lead(7,{'Last Verified':'not a date'})], invalidDate:true},
  {name:'Ignored Contact ID', rows:[lead(8,out),lead(81,{'Contact ID':'id-8'})], ignore:'id'},
  {name:'Ignored LinkedIn', rows:[lead(9,out),lead(91,{'LinkedIn URL':'http://www.linkedin.com/in/LEA-9/?trk=csv'})], ignore:'linkedin'},
  {name:'Opted-out alternate address', rows:[lead(10,{...out,'Email 2':' LEA101@co101.example '}),lead(101)]},
];
export const control = lead(0);
export const table = [headers, control, ...cases.flatMap(c=>c.rows)];
